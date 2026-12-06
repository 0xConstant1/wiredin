package tls

import (
	stdtls "crypto/tls"
	"net"
	"sync/atomic"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

type countingConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *countingConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(b)
}

// TestBrainpoolChain has the server send an unrelated brainpool certificate
// after its leaf.
func TestBrainpoolChain(t *testing.T) {
	extra := readPEMCert(t, "brainpoolP256r1.pem")
	p := testpeer.Start(t, func(c *stdtls.Config) {
		cert := c.Certificates[0]
		cert.Certificate = append(cert.Certificate[:len(cert.Certificate):len(cert.Certificate)], extra)
		c.Certificates = []stdtls.Certificate{cert}
	})
	for _, c := range []struct {
		name    string
		version uint16
		stack   Stack
		reject  bool
	}{
		{"Go TLS 1.3", VersionTLS13, Stack{}, false},
		{"BoringSSL TLS 1.3", VersionTLS13, BoringSSL(), true},
		{"BoringSSL TLS 1.2", VersionTLS12, BoringSSL(), true},
		{"NSS TLS 1.3", VersionTLS13, NSS(), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			nc, err := net.Dial("tcp", p.Addr)
			if err != nil {
				t.Fatal(err)
			}
			cc := &countingConn{Conn: nc}
			spec := handshakeSpec(t, c.version)
			conn := UClientWithStack(cc, peerConfig(p, spec), spec, c.stack)
			err = conn.Handshake()
			conn.Close()
			if !c.reject {
				if err != nil {
					t.Fatalf("handshake: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("handshake accepted the chain")
			}
			if n := cc.writes.Load(); n != 1 {
				t.Errorf("%d writes, want the ClientHello alone: %v", n, err)
			}
		})
	}
}
