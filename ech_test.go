package wiredin

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

// echKeys makes an X25519, HKDF-SHA256, AES-128-GCM ECH config.
func echKeys(t *testing.T, publicName string, id uint8) ([]byte, []tls.EncryptedClientHelloKey) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var c cryptobyte.Builder
	c.AddUint16(0xfe0d)
	c.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(0x0020)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(1); b.AddUint16(1) })
		b.AddUint8(32)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
		b.AddUint16(0)
	})
	config := c.BytesOrPanic()
	var l cryptobyte.Builder
	l.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(config) })
	return l.BytesOrPanic(), []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: key.Bytes(), SendAsRetry: true}}
}

func echPeer(t *testing.T, keys []tls.EncryptedClientHelloKey, configure func(*tls.Config)) *testpeer.Peer {
	return testpeer.Start(t, func(c *tls.Config) {
		c.EncryptedClientHelloKeys = keys
		if configure != nil {
			configure(c)
		}
	})
}

func echConfig(p *testpeer.Peer, list []byte) *tls.Config {
	c := p.ClientConfig()
	c.EncryptedClientHelloConfigList = list
	return c
}

func normalizedGREASE(in []uint16) []uint16 {
	out := slices.Clone(in)
	for i, v := range out {
		if v&0x0f0f == 0x0a0a && v>>8 == v&0xff {
			out[i] = GREASE
		}
	}
	return out
}

func TestECHAccepted(t *testing.T) {
	list, keys := echKeys(t, "public.peer.test", 1)
	p := echPeer(t, keys, nil)
	c, err := dialPeer(t, p, echConfig(p, list), chromeLikeProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
	if !c.ConnectionState().ECHAccepted {
		t.Fatal("ECH not accepted")
	}
	h := p.Hellos()[0]
	if h.ServerName != "peer.test" {
		t.Errorf("inner server name %q", h.ServerName)
	}
	if got := normalizedGREASE(h.SupportedVersions); !slices.Equal(got, []uint16{GREASE, tls.VersionTLS13}) {
		t.Errorf("inner versions %#04x", got)
	}
	want := []uint16{0, 0xfe0d, 43, GREASE, 16, 45, 51, 13, 10, 27, 17613, 18, 5, GREASE}
	if got := normalizedGREASE(h.Extensions); !slices.Equal(got, want) {
		t.Errorf("inner extensions %d, want %d", got, want)
	}
}

func TestECHRejected(t *testing.T) {
	list, _ := echKeys(t, "public.peer.test", 1)
	retry, keys := echKeys(t, "public.peer.test", 2)
	// The certificate names only the public name: checking it against the
	// inner name would fail before the rejection is reported.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"public.peer.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	p := echPeer(t, keys, func(c *tls.Config) {
		c.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	})
	cfg := echConfig(p, list)
	leaf, _ := x509.ParseCertificate(der)
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(leaf)
	var verified []tls.ConnectionState
	cfg.EncryptedClientHelloRejectionVerify = func(cs tls.ConnectionState) error {
		verified = append(verified, cs)
		return nil
	}
	_, err = dialPeer(t, p, cfg, chromeLikeProfile())
	rej, ok := errors.AsType[*tls.ECHRejectionError](err)
	if !ok {
		t.Fatalf("err = %v, want an ECHRejectionError", err)
	}
	if !bytes.Equal(rej.RetryConfigList, retry) {
		t.Errorf("retry configs %x, want %x", rej.RetryConfigList, retry)
	}
	if len(verified) != 1 || verified[0].ServerName != p.PublicName {
		t.Fatalf("rejection verified %d times", len(verified))
	}
	if certs := verified[0].PeerCertificates; len(certs) != 1 || !certs[0].Equal(leaf) {
		t.Errorf("rejection verified %d certificates, want the server's", len(certs))
	}
}

func TestECHHelloRetryRequest(t *testing.T) {
	list, keys := echKeys(t, "public.peer.test", 1)
	p := echPeer(t, keys, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} })
	c, err := dialPeer(t, p, echConfig(p, list), chromeLikeProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
	if st := c.ConnectionState(); !st.ECHAccepted || !st.HelloRetryRequest {
		t.Fatalf("ECHAccepted %v, HelloRetryRequest %v", st.ECHAccepted, st.HelloRetryRequest)
	}
}

func TestECHResumption(t *testing.T) {
	list, keys := echKeys(t, "public.peer.test", 1)
	p := echPeer(t, keys, nil)
	cfg := echConfig(p, list)
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		c, err := dialPeer(t, p, cfg, chromeLikeProfile())
		if err != nil {
			t.Fatal(err)
		}
		echo(t, c)
		st := c.ConnectionState()
		c.Close()
		if !st.ECHAccepted || st.DidResume != (i == 1) {
			t.Fatalf("connection %d: ECHAccepted %v, DidResume %v", i, st.ECHAccepted, st.DidResume)
		}
	}
}

func TestECHServerPicksTLS12(t *testing.T) {
	list, _ := echKeys(t, "public.peer.test", 1)
	p := testpeer.Start(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	_, err := dialPeer(t, p, echConfig(p, list), chromeLikeProfile())
	if err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("err = %v, want a version error", err)
	}
}

func TestECHNeedsExtension(t *testing.T) {
	list, _ := echKeys(t, "public.peer.test", 1)
	_, err := UClient(nil, &tls.Config{EncryptedClientHelloConfigList: list}, tls13Profile())
	if err == nil || !strings.Contains(err.Error(), "needs a GREASEECHExtension") {
		t.Fatalf("err = %v", err)
	}
}

type recordConn struct {
	net.Conn
	sent bytes.Buffer
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.sent.Write(b)
	return c.Conn.Write(b)
}

type ticketCache struct {
	tls.ClientSessionCache
	tickets [][]byte
}

func (c *ticketCache) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		if t, _, err := cs.ResumptionState(); err == nil {
			c.tickets = append(c.tickets, t)
		}
	}
	c.ClientSessionCache.Put(key, cs)
}

func TestECHHidesTLS12Ticket(t *testing.T) {
	cache := &ticketCache{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	p12 := testpeer.Start(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	cfg := p12.ClientConfig()
	cfg.ClientSessionCache = cache
	c, err := dialPeer(t, p12, cfg, chromeLikeProfile())
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	c.Close()
	if len(cache.tickets) == 0 {
		t.Fatal("no TLS 1.2 ticket stored")
	}

	list, keys := echKeys(t, "public.peer.test", 1)
	p := echPeer(t, keys, nil)
	cfg = echConfig(p, list)
	cfg.ClientSessionCache = cache
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	rc := &recordConn{Conn: nc}
	u, err := UClient(rc, cfg, chromeLikeProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.Handshake(); err != nil {
		t.Fatal(err)
	}
	if !u.ConnectionState().ECHAccepted {
		t.Fatal("ECH not accepted")
	}
	if bytes.Contains(rc.sent.Bytes(), cache.tickets[0]) {
		t.Fatal("the TLS 1.2 ticket went out in the clear")
	}
}
