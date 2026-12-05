package wiredin

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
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
	cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		schemes = cri.SignatureSchemes
		return &cert, nil
	}
	c, err := dialPeer(t, p, cfg, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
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
