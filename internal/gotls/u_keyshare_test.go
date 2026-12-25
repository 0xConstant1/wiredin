package tls

import (
	"bytes"
	stdtls "crypto/tls"
	"net"
	"reflect"
	"sync"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

type uRecordingConn struct {
	net.Conn
	mu     sync.Mutex
	out    []byte
	writes []int // the length of each write
}

func (c *uRecordingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.out = append(c.out, b...)
	c.writes = append(c.writes, len(b))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// hellos returns the plaintext handshake records the client wrote.
func (c *uRecordingConn) hellos() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]byte
	for b := c.out; len(b) >= 5; {
		n := int(b[3])<<8 | int(b[4])
		if b[0] == byte(recordTypeHandshake) {
			out = append(out, b[5:5+n])
		}
		b = b[5+n:]
	}
	return out
}

func sharesSpec(curves, shares []stdtls.CurveID) *ClientHelloSpec {
	s := handshakeSpec(nil, VersionTLS13)
	for i, e := range s.Extensions {
		switch e.(type) {
		case *SupportedCurvesExtension:
			s.Extensions[i] = &SupportedCurvesExtension{Curves: curves}
		case *KeyShareExtension:
			s.Extensions[i] = &KeyShareExtension{Groups: shares}
		}
	}
	return s
}

func dialRecorded(t *testing.T, p *testpeer.Peer, spec *ClientHelloSpec) (*Conn, *uRecordingConn) {
	t.Helper()
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	rc := &uRecordingConn{Conn: nc}
	c := UClient(rc, peerConfig(p, spec), spec)
	if err := c.Handshake(); err != nil {
		nc.Close()
		t.Fatal(err)
	}
	return c, rc
}

func findExt(t *testing.T, msg []byte, id uint16) []byte {
	t.Helper()
	for _, e := range parseExts(t, msg) {
		if e.id == id {
			return e.body
		}
	}
	return nil
}

type share struct {
	group uint16
	data  []byte
}

func parseShares(t *testing.T, msg []byte) []share {
	t.Helper()
	body := findExt(t, msg, extensionKeyShare)
	var out []share
	for b := body[2:]; len(b) > 0; {
		n := int(b[2])<<8 | int(b[3])
		out = append(out, share{uint16(b[0])<<8 | uint16(b[1]), b[4 : 4+n]})
		b = b[4+n:]
	}
	return out
}

func TestSecondKeyShareChosen(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.CurvePreferences = []stdtls.CurveID{stdtls.CurveP256} })
	both := []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}
	c, _ := dialRecorded(t, p, sharesSpec(both, both))
	st := c.ConnectionState()
	echo(t, c)
	if st.HelloRetryRequest {
		t.Error("HelloRetryRequest for a group already shared")
	}
	if got := p.States()[0].CurveID; got != stdtls.CurveP256 {
		t.Errorf("curve = %v", got)
	}
}

// TestHybridX25519Key checks that an X25519 share after an X25519MLKEM768
// one has its own key unless the spec reuses the hybrid's, and that the
// server's pick of either completes the handshake.
func TestHybridX25519Key(t *testing.T) {
	groups := []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	for _, reuse := range []bool{false, true} {
		for _, pick := range groups {
			p := testpeer.Start(t, func(c *stdtls.Config) { c.CurvePreferences = []stdtls.CurveID{pick} })
			spec := sharesSpec(groups, groups)
			for _, e := range spec.Extensions {
				if ks, ok := e.(*KeyShareExtension); ok {
					ks.ReuseX25519 = reuse
				}
			}
			c, rc := dialRecorded(t, p, spec)
			st := c.ConnectionState()
			echo(t, c)
			if st.HelloRetryRequest {
				t.Errorf("reuse %v, %v: HelloRetryRequest for a group already shared", reuse, pick)
			}
			shares := parseShares(t, rc.hellos()[0])
			if len(shares) != 2 || shares[0].group != uint16(X25519MLKEM768) || shares[1].group != uint16(X25519) {
				t.Fatalf("shares = %v", shares)
			}
			hybrid := shares[0].data
			if same := bytes.Equal(hybrid[len(hybrid)-32:], shares[1].data); same != reuse {
				t.Errorf("reuse %v, %v: X25519 share is the hybrid's: %v", reuse, pick, same)
			}
		}
	}
}

// TestKeySharesDropped checks that a connection holds no key share private
// keys once the server has answered, in TLS 1.3 and when it picks TLS 1.2.
func TestKeySharesDropped(t *testing.T) {
	groups := []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	for _, max := range []uint16{stdtls.VersionTLS13, stdtls.VersionTLS12} {
		p := testpeer.Start(t, func(c *stdtls.Config) { c.MaxVersion = max })
		c, _ := dialRecorded(t, p, sharesSpec(groups, groups))
		if v := c.ConnectionState().Version; v != max {
			t.Fatalf("version %x", v)
		}
		echo(t, c)
		if c.u.keys != nil {
			t.Errorf("version %x: %d key shares kept", max, len(c.u.keys))
		}
	}
}

func TestHelloRetryRerenders(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.CurvePreferences = []stdtls.CurveID{stdtls.CurveP384} })
	c, rc := dialRecorded(t, p, sharesSpec(
		[]stdtls.CurveID{stdtls.X25519, stdtls.CurveP384}, []stdtls.CurveID{stdtls.X25519}))
	st := c.ConnectionState()
	echo(t, c)
	if !st.HelloRetryRequest {
		t.Fatal("no HelloRetryRequest")
	}
	h := rc.hellos()
	if len(h) < 2 {
		t.Fatalf("%d hellos", len(h))
	}
	if a, b := extIDs(parseExts(t, h[0])), extIDs(parseExts(t, h[1])); !reflect.DeepEqual(a, b) {
		t.Errorf("order changed: %x then %x", a, b)
	}
	if s := parseShares(t, h[1]); len(s) != 1 || s[0].group != uint16(CurveP384) {
		t.Errorf("second shares = %v", s)
	}
}

func TestHelloRetryToHybridFallback(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.CurvePreferences = []stdtls.CurveID{stdtls.X25519} })
	c, _ := dialRecorded(t, p, sharesSpec(
		[]stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}, []stdtls.CurveID{stdtls.X25519MLKEM768}))
	st := c.ConnectionState()
	echo(t, c)
	if !st.HelloRetryRequest {
		t.Fatal("no HelloRetryRequest")
	}
}
