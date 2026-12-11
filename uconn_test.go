package wiredin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/testpeer"
)

func TestUConnHandshake(t *testing.T) {
	p := testpeer.Start(t, nil)
	c, err := dialPeer(t, p, nil, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
	st := c.ConnectionState()
	if st.Version != tls.VersionTLS13 || !st.HandshakeComplete || st.ServerName != p.ServerName {
		t.Fatalf("state %+v", st)
	}
	ekm, err := c.ExportKeyingMaterial("EXPORTER-test", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	ps := p.States()[0]
	want, err := ps.ExportKeyingMaterial("EXPORTER-test", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ekm, want) {
		t.Fatal("exported keying material differs from the peer's")
	}
	if got, err := st.ExportKeyingMaterial("EXPORTER-test", nil, 32); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ConnectionState().ExportKeyingMaterial: %x, %v", got, err)
	}
}

func clientCert(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestGetClientCertificate(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert })
	cert := clientCert(t)
	cfg := p.ClientConfig()
	var schemes []tls.SignatureScheme
	type key struct{}
	var seen any
	cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		schemes = cri.SignatureSchemes
		if ctx := cri.Context(); ctx != nil {
			seen = ctx.Value(key{})
		}
		return &cert, nil
	}
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := UClient(nc, cfg, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.HandshakeContext(context.WithValue(context.Background(), key{}, "v")); err != nil {
		t.Fatal(err)
	}
	if seen != "v" {
		t.Errorf("CertificateRequestInfo.Context carried %v, not the handshake's context", seen)
	}
	echo(t, c)
	if len(schemes) == 0 {
		t.Error("callback saw no signature schemes")
	}
	if n := len(p.States()[0].PeerCertificates); n != 1 {
		t.Errorf("peer saw %d client certificates", n)
	}
}

func TestErrorsAreStandard(t *testing.T) {
	p := testpeer.Start(t, nil)
	cfg := p.ClientConfig()
	cfg.RootCAs = x509.NewCertPool()
	_, err := dialPeer(t, p, cfg, tls13Profile())
	if err == nil {
		t.Fatal("untrusted peer accepted")
	}
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) || len(verr.UnverifiedCertificates) == 0 {
		t.Errorf("no tls.CertificateVerificationError in %v", err)
	}
}

func TestStackAliases(t *testing.T) {
	if OpenSSL3().Renegotiation != RenegOpenSSL || SunJSSE25().SNI != SNIRequiresDot {
		t.Fatal("aliases disagree with the built-ins")
	}
	_ = Profile{Stack: SunJSSE25()}
}

func TestProfileStackReachesConn(t *testing.T) {
	hello := func(stack Stack) []byte {
		client, server := net.Pipe()
		defer server.Close()
		p := testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS13) })
		p.Stack = stack
		c, err := UClient(client, &tls.Config{ServerName: "localhost"}, p)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c.Handshake()
			client.Close()
		}()
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(server, hdr); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
		if _, err := io.ReadFull(server, body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	if !bytes.Contains(hello(Stack{}), []byte("localhost")) {
		t.Fatal("Go stack omitted SNI for localhost")
	}
	if bytes.Contains(hello(SunJSSE25()), []byte("localhost")) {
		t.Error("SunJSSE25 profile sent SNI for a dotless host")
	}
}

func TestTLS13PaddingRange(t *testing.T) {
	for _, pad := range []int{-1, 256} {
		p := tls13Profile()
		p.Stack.TLS13Padding = pad
		if _, err := UClient(nil, &tls.Config{ServerName: "example.com"}, p); err == nil {
			t.Errorf("accepted TLS13Padding %d", pad)
		}
	}
}
