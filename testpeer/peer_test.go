package testpeer

import (
	"crypto/tls"
	"io"
	"testing"
)

func dialEcho(t *testing.T, p *Peer) tls.ConnectionState {
	t.Helper()
	c, err := tls.Dial("tcp", p.Addr, p.ClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	return c.ConnectionState()
}

func TestPeerEcho(t *testing.T) {
	p := Start(t, nil)
	dialEcho(t, p)
	if n := len(p.Hellos()); n != 1 {
		t.Fatalf("hellos = %d", n)
	}
	if s := p.States(); len(s) != 1 || !s[0].HandshakeComplete {
		t.Fatalf("states = %v", s)
	}
}

func TestPeerConfigure(t *testing.T) {
	p := Start(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	if v := dialEcho(t, p).Version; v != tls.VersionTLS12 {
		t.Fatalf("version = %x", v)
	}
}
