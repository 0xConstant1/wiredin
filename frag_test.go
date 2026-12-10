package wiredin

import (
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/testpeer"
)

// writesConn records each Write.
type writesConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *writesConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), b...))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *writesConn) all() (writes [][]byte, stream []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, w := range c.writes {
		stream = append(stream, w...)
	}
	return c.writes, stream
}

type record struct {
	typ     byte
	payload []byte
}

func records(t *testing.T, stream []byte) []record {
	t.Helper()
	var out []record
	for len(stream) >= 5 {
		n := int(stream[3])<<8 | int(stream[4])
		if len(stream) < 5+n {
			t.Fatalf("truncated record")
		}
		out = append(out, record{stream[0], stream[5 : 5+n]})
		stream = stream[5+n:]
	}
	return out
}

// plainHandshake returns the client's unprotected handshake records and
// the messages they carry.
func plainHandshake(t *testing.T, stream []byte) (recs []record, msgs [][]byte) {
	t.Helper()
	var data []byte
	for _, r := range records(t, stream) {
		if r.typ == 23 {
			break
		}
		if r.typ == 22 {
			recs = append(recs, r)
			data = append(data, r.payload...)
		}
	}
	for len(data) >= 4 {
		n := 4 + (int(data[1])<<16 | int(data[2])<<8 | int(data[3]))
		msgs = append(msgs, data[:n])
		data = data[n:]
	}
	return recs, msgs
}

func dialRecorded(t *testing.T, p *testpeer.Peer, prof Profile, opts ...Option) (*UConn, *writesConn) {
	t.Helper()
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	wc := &writesConn{Conn: nc}
	c, err := UClient(wc, p.ClientConfig(), prof, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	return c, wc
}

func TestFragmentRecords(t *testing.T) {
	p := testpeer.Start(t, nil)
	_, wc := dialRecorded(t, p, Chrome(), WithFragmentation(Fragmentation{RecordSize: 100}))
	_, stream := wc.all()
	recs, msgs := plainHandshake(t, stream)
	if len(msgs) != 1 || msgs[0][0] != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	if len(recs) < 2 {
		t.Fatalf("%d records", len(recs))
	}
	for i, r := range recs {
		if len(r.payload) > 100 {
			t.Errorf("record %d has %d bytes", i, len(r.payload))
		}
	}
}

func TestFragmentSegments(t *testing.T) {
	p := testpeer.Start(t, nil)
	c, wc := dialRecorded(t, p, tls13Profile(), WithFragmentation(Fragmentation{SegmentSize: 1, Delay: time.Millisecond}))
	_, stream := wc.all()
	hello := 5 + len(records(t, stream)[0].payload)
	writes, _ := wc.all()
	for i := range hello {
		if len(writes[i]) != 1 {
			t.Fatalf("write %d of the hello has %d bytes", i, len(writes[i]))
		}
	}
	if len(writes[hello]) == 1 {
		t.Error("the write after the hello was split")
	}
	n := len(writes)
	echo(t, c)
	if writes, _ = wc.all(); len(writes) != n+1 {
		t.Errorf("an application write took %d socket writes", len(writes)-n)
	}
}

func TestFragmentAfterHRR(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} })
	_, wc := dialRecorded(t, p, tls13Profile(), WithFragmentation(Fragmentation{RecordSize: 50}))
	_, stream := wc.all()
	recs, msgs := plainHandshake(t, stream)
	if len(msgs) != 2 || msgs[0][0] != 1 || msgs[1][0] != 1 {
		t.Fatalf("%d messages, want two ClientHellos", len(msgs))
	}
	for i, r := range recs {
		if len(r.payload) > 50 {
			t.Errorf("record %d has %d bytes", i, len(r.payload))
		}
	}
}

func TestFragmentationErrors(t *testing.T) {
	for _, f := range []Fragmentation{{RecordSize: -1}, {SegmentSize: -1}, {Delay: -1}} {
		if _, err := UClient(nil, &tls.Config{ServerName: "example.com"}, tls13Profile(), WithFragmentation(f)); err == nil || !strings.Contains(err.Error(), "negative") {
			t.Errorf("%+v: err = %v", f, err)
		}
	}
	if _, err := QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "example.com"}}, quicProfile(), WithFragmentation(Fragmentation{RecordSize: 10})); err == nil || !strings.Contains(err.Error(), "QUIC") {
		t.Errorf("QUIC: err = %v", err)
	}
}

// TestHelloRecordVersion checks that a stack's HelloRecordVersion goes in
// every record of the first flight, fragmented or not, and that the zero
// Stack sends TLS 1.0 there, as Go.
func TestHelloRecordVersion(t *testing.T) {
	p := testpeer.Start(t, nil)
	jsse := Profile{Name: "jsse", Spec: Chrome().Spec, Stack: SunJSSE25()}
	for _, c := range []struct {
		name string
		prof Profile
		opts []Option
		want uint16
	}{
		{"Go", Profile{Name: "go", Spec: Chrome().Spec}, nil, tls.VersionTLS10},
		{"SunJSSE25", jsse, nil, tls.VersionTLS12},
		{"SunJSSE25 fragmented", jsse, []Option{WithFragmentation(Fragmentation{RecordSize: 100})}, tls.VersionTLS12},
	} {
		_, wc := dialRecorded(t, p, c.prof, c.opts...)
		_, stream := wc.all()
		hello := 0
		for s := stream; len(s) >= 5 && s[0] == 22; s = s[5+(int(s[3])<<8|int(s[4])):] {
			if v := uint16(s[1])<<8 | uint16(s[2]); v != c.want {
				t.Errorf("%s: record %d has version %#04x, want %#04x", c.name, hello, v, c.want)
			}
			hello++
		}
		if hello == 0 || (c.opts != nil) != (hello > 1) {
			t.Errorf("%s: %d hello records", c.name, hello)
		}
	}
}
