package tls

import (
	stdtls "crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/testpeer"
)

// falseStartRelay sits between a client and peer. It holds the server's
// ChangeCipherSpec until the client has sent application data or wait has
// passed, and records which came first.
type falseStartRelay struct {
	ln       net.Listener
	wait     time.Duration
	corrupt  bool // flip a byte of the server's Finished
	appFirst chan bool
}

func startRelay(t *testing.T, p *testpeer.Peer, wait time.Duration, corrupt bool) *falseStartRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &falseStartRelay{ln: ln, wait: wait, corrupt: corrupt, appFirst: make(chan bool, 4)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			cc, err := ln.Accept()
			if err != nil {
				return
			}
			sc, err := net.Dial("tcp", p.Addr)
			if err != nil {
				cc.Close()
				return
			}
			go r.relay(cc, sc)
		}
	}()
	return r
}

func readRecordRaw(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	rec := make([]byte, 5+(int(hdr[3])<<8|int(hdr[4])))
	copy(rec, hdr)
	_, err := io.ReadFull(r, rec[5:])
	return rec, err
}

func (r *falseStartRelay) relay(cc, sc net.Conn) {
	defer cc.Close()
	defer sc.Close()
	app := make(chan struct{})
	var once sync.Once
	go func() {
		for {
			rec, err := readRecordRaw(cc)
			if err != nil {
				sc.Close()
				return
			}
			if rec[0] == byte(recordTypeApplicationData) {
				once.Do(func() { close(app) })
			}
			if _, err := sc.Write(rec); err != nil {
				return
			}
		}
	}()
	held, ccsSeen := false, false
	for {
		rec, err := readRecordRaw(sc)
		if err != nil {
			return
		}
		switch {
		case rec[0] == byte(recordTypeChangeCipherSpec) && !held:
			held = true
			select {
			case <-app:
				r.appFirst <- true
			case <-time.After(r.wait):
				r.appFirst <- false
			}
			ccsSeen = true
		case rec[0] == byte(recordTypeHandshake) && ccsSeen && r.corrupt:
			rec[len(rec)-1] ^= 0xff
			ccsSeen = false
		}
		if _, err := cc.Write(rec); err != nil {
			return
		}
	}
}

func falseStartSpec(suites ...uint16) *ClientHelloSpec {
	spec := handshakeSpec(nil, VersionTLS12)
	spec.Extensions = append(spec.Extensions, &SessionTicketExtension{})
	if len(suites) > 0 {
		spec.CipherSuites = suites
	}
	return spec
}

// dialFalseStart handshakes through r and echoes once; it reports whether
// the client's application data left before the server's ChangeCipherSpec.
func dialFalseStart(t *testing.T, r *falseStartRelay, p *testpeer.Peer, spec *ClientHelloSpec, stack Stack, cache ClientSessionCache) (bool, *Conn) {
	t.Helper()
	nc, err := net.Dial("tcp", r.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if cache == nil {
		cache = NewLRUClientSessionCache(1)
	}
	config := peerConfig(p, spec)
	config.ClientSessionCache = cache
	c := UClientWithStack(nc, config, spec, stack)
	if err := c.Handshake(); err != nil {
		nc.Close()
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	select {
	case first := <-r.appFirst:
		return first, c
	default:
		return false, c // no ChangeCipherSpec held: the server finished first
	}
}

func TestFalseStart(t *testing.T) {
	alpn := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	noALPN := testpeer.Start(t, nil)
	cbc := []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
	for _, c := range []struct {
		name  string
		peer  *testpeer.Peer
		spec  *ClientHelloSpec
		stack Stack
		want  bool
	}{
		{"BoringSSL", alpn, falseStartSpec(), BoringSSL(), true},
		{"Go", alpn, falseStartSpec(), Stack{}, false},
		{"NSS", alpn, falseStartSpec(), NSS(), false},
		{"BoringSSL without ALPN", noALPN, falseStartSpec(), BoringSSL(), false},
		{"BoringSSL with CBC", alpn, falseStartSpec(cbc...), BoringSSL(), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			wait := 5 * time.Second
			if !c.want {
				wait = 300 * time.Millisecond
			}
			r := startRelay(t, c.peer, wait, false)
			got, conn := dialFalseStart(t, r, c.peer, c.spec, c.stack, nil)
			conn.Close()
			if got != c.want {
				t.Errorf("application data before the server's ChangeCipherSpec: %v, want %v", got, c.want)
			}
		})
	}
}

func TestFalseStartResumes(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	r := startRelay(t, p, 5*time.Second, false)
	cache := NewLRUClientSessionCache(4)
	first, c := dialFalseStart(t, r, p, falseStartSpec(), BoringSSL(), cache)
	c.Close()
	if !first {
		t.Fatal("the first connection did not False Start")
	}
	r.wait = 300 * time.Millisecond
	_, c = dialFalseStart(t, r, p, falseStartSpec(), BoringSSL(), cache)
	defer c.Close()
	if !c.ConnectionState().DidResume {
		t.Error("the session from a False Started connection was not resumed")
	}
}

func TestFalseStartBadServerFinished(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	r := startRelay(t, p, 5*time.Second, true)
	nc, err := net.Dial("tcp", r.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	spec := falseStartSpec()
	c := UClientWithStack(nc, cachedConfig(p, spec), spec, BoringSSL())
	defer c.Close()
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 4)); err == nil {
		t.Fatal("Read succeeded after a corrupt server Finished")
	}
	if _, err := c.Read(make([]byte, 4)); err == nil {
		t.Error("a second Read succeeded")
	}
	if _, err := c.Write([]byte("more")); err == nil {
		t.Error("Write succeeded after a corrupt server Finished")
	}
}

func TestFalseStartExporter(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	r := startRelay(t, p, 5*time.Second, false)
	nc, err := net.Dial("tcp", r.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	spec := falseStartSpec()
	c := UClientWithStack(nc, cachedConfig(p, spec), spec, Stack{FalseStart: true})
	defer c.Close()
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	st := c.ConnectionState()
	if !st.HandshakeComplete || st.NegotiatedProtocol != "h2" {
		t.Fatalf("state %+v", st)
	}
	if _, err := st.ExportKeyingMaterial("label", nil, 16); err != nil {
		t.Errorf("ExportKeyingMaterial before the server's Finished: %v", err)
	}
}

func cachedConfig(p *testpeer.Peer, spec *ClientHelloSpec) *Config {
	config := peerConfig(p, spec)
	config.ClientSessionCache = NewLRUClientSessionCache(1)
	return config
}

// TestFalseStartReaderFirst has a Read waiting for the server's Finished
// while another goroutine writes, as an HTTP/2 client does.
func TestFalseStartReaderFirst(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	r := startRelay(t, p, 5*time.Second, false)
	nc, err := net.Dial("tcp", r.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	spec := falseStartSpec()
	c := UClientWithStack(nc, cachedConfig(p, spec), spec, BoringSSL())
	defer c.Close()
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	read := make(chan string, 1)
	go func() {
		buf := make([]byte, 4)
		_, err := io.ReadFull(c, buf)
		if err != nil {
			read <- err.Error()
			return
		}
		read <- string(buf)
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-read:
		if got != "ping" {
			t.Fatalf("read %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Read and Write deadlocked")
	}
	if !<-r.appFirst {
		t.Error("the write did not False Start")
	}
}
