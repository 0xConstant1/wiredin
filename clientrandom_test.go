package wiredin

import (
	"bytes"
	"crypto/tls"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func TestWithClientRandom(t *testing.T) {
	random := bytes.Repeat([]byte{0x5a}, 32)
	for _, c := range []struct {
		name   string
		peer   func(*tls.Config)
		prof   Profile
		hellos int
	}{
		{"TLS 1.3", nil, Chrome(), 1},
		{"TLS 1.2", nil, testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) }), 1},
		{"HelloRetryRequest", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} }, Chrome(), 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := testpeer.Start(t, c.peer)
			_, wc := dialRecorded(t, p, c.prof, WithClientRandom(random))
			_, stream := wc.all()
			n := 0
			for _, r := range records(t, stream) {
				if r.typ == 22 && r.payload[0] == 1 {
					n++
					if !bytes.Equal(r.payload[6:38], random) {
						t.Errorf("hello %d carries random %x", n, r.payload[6:38])
					}
				}
			}
			if n != c.hellos {
				t.Fatalf("%d ClientHellos, want %d", n, c.hellos)
			}
		})
	}
}

func TestWithClientRandomErrors(t *testing.T) {
	p := testpeer.Start(t, nil)
	if _, err := UClient(nil, p.ClientConfig(), Chrome(), WithClientRandom(make([]byte, 31))); err == nil || !strings.Contains(err.Error(), "32") {
		t.Errorf("31-byte random: %v", err)
	}
	list, _ := echKeys(t, "public.example", 1)
	config := p.ClientConfig()
	config.EncryptedClientHelloConfigList = list
	if _, err := UClient(nil, config, Chrome(), WithClientRandom(make([]byte, 32))); err == nil || !strings.Contains(err.Error(), "ECH") {
		t.Errorf("ECH: %v", err)
	}
	q := &tls.QUICConfig{TLSConfig: p.ClientConfig()}
	if _, err := QUICClient(q, ChromeQUIC(), WithClientRandom(make([]byte, 32))); err == nil {
		t.Error("QUICClient took WithClientRandom")
	}
}
