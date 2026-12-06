package wiredin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/testpeer"
)

func seedOf(b byte) Seed {
	var s Seed
	s[0] = b
	return s
}

func TestRandomizedDeterministic(t *testing.T) {
	a, b := Randomized(seedOf(1), true).Spec(), Randomized(seedOf(1), true).Spec()
	if !reflect.DeepEqual(a, b) {
		t.Error("one seed gives two specs")
	}
	if reflect.DeepEqual(a, Randomized(seedOf(2), true).Spec()) {
		t.Error("two seeds give one spec")
	}
	if _, err := NewSeed(); err != nil {
		t.Fatal(err)
	}
}

func TestRandomizedHandshakes(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} })
	for i := range 64 {
		for _, alpn := range []bool{false, true} {
			prof := Randomized(seedOf(byte(i)), alpn)
			c, err := dialPeer(t, p, nil, prof)
			if err != nil {
				j, _ := MarshalSpecJSON(prof.Spec())
				t.Fatalf("seed %d alpn %v: %v\n%s", i, alpn, err, j)
			}
			echo(t, c)
			c.Close()
		}
	}
}

func TestRandomizedALPN(t *testing.T) {
	for i := range 16 {
		for _, alpn := range []bool{false, true} {
			var got []string
			found := false
			for _, e := range Randomized(seedOf(byte(i)), alpn).Spec().Extensions {
				if x, ok := e.(*ALPNExtension); ok {
					found, got = true, x.Protocols
				}
			}
			if found != alpn || (alpn && !slices.Equal(got, []string{"h2", "http/1.1"})) {
				t.Errorf("seed %d alpn %v: ALPN %v %v", i, alpn, found, got)
			}
		}
	}
}

func TestRandomizedVaries(t *testing.T) {
	shapes := map[string]bool{}
	for i := range 16 {
		j, err := MarshalSpecJSON(Randomized(seedOf(byte(i)), true).Spec())
		if err != nil {
			t.Fatal(err)
		}
		shapes[string(j)] = true
	}
	if len(shapes) < 16 {
		t.Errorf("16 seeds give %d shapes", len(shapes))
	}
}

func selfSigned(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func offersTLS12(s *ClientHelloSpec) bool {
	for _, e := range s.Extensions {
		if v, ok := e.(*SupportedVersionsExtension); ok {
			return slices.Contains(v.Versions, tls.VersionTLS12)
		}
	}
	return false
}

// TestRandomizedServerKinds dials servers testpeer does not cover: a P-384
// certificate under TLS 1.3, and TLS 1.2-only servers with an RSA or an
// ECDSA certificate.
func TestRandomizedServerKinds(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, c := range []struct {
		name string
		cert tls.Certificate
		max  uint16
	}{
		{"TLS 1.3 P-384", selfSigned(t, p384), tls.VersionTLS13},
		{"TLS 1.2 RSA", selfSigned(t, rsaKey), tls.VersionTLS12},
		{"TLS 1.2 ECDSA", selfSigned(t, p256), tls.VersionTLS12},
	} {
		p := testpeer.Start(t, func(cfg *tls.Config) {
			cfg.Certificates = []tls.Certificate{c.cert}
			cfg.MaxVersion = c.max
		})
		for i := range 64 {
			prof := Randomized(seedOf(byte(i)), true)
			if c.max == tls.VersionTLS12 && !offersTLS12(prof.Spec()) {
				continue
			}
			conn, err := dialPeer(t, p, &tls.Config{ServerName: "localhost", InsecureSkipVerify: true}, prof)
			if err != nil {
				j, _ := MarshalSpecJSON(prof.Spec())
				t.Errorf("%s: seed %d: %v\n%s", c.name, i, err, j)
				continue
			}
			conn.Close()
		}
	}
}

// TestRandomizedHybridFirst: every shape leads its groups and key shares
// with X25519MLKEM768, as browsers do and as REALITY's server requires.
func TestRandomizedHybridFirst(t *testing.T) {
	for i := range 256 {
		var groups, shares []tls.CurveID
		for _, e := range Randomized(seedOf(byte(i)), true).Spec().Extensions {
			switch x := e.(type) {
			case *SupportedCurvesExtension:
				groups = x.Curves
			case *KeyShareExtension:
				shares = x.Groups
			}
		}
		if len(groups) == 0 || groups[0] != tls.X25519MLKEM768 || len(shares) == 0 || shares[0] != tls.X25519MLKEM768 {
			t.Fatalf("seed %d: groups %v, key shares %v", i, groups, shares)
		}
	}
}
