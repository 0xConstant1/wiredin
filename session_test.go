package wiredin

import (
	"crypto/tls"
	"slices"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func resumes(t *testing.T, p *testpeer.Peer, cache tls.ClientSessionCache, prof Profile) bool {
	t.Helper()
	cfg := p.ClientConfig()
	cfg.ClientSessionCache = cache
	var last bool
	for range 2 {
		c, err := dialPeer(t, p, cfg, prof)
		if err != nil {
			t.Fatal(err)
		}
		echo(t, c)
		last = c.ConnectionState().DidResume
		c.Close()
	}
	return last
}

func TestResumeTLS13(t *testing.T) {
	p := testpeer.Start(t, nil)
	if !resumes(t, p, tls.NewLRUClientSessionCache(4), tls13Profile()) {
		t.Fatal("second connection did not resume")
	}
}

func TestResumeTLS12(t *testing.T) {
	p := testpeer.Start(t, nil)
	prof := testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) })
	if !resumes(t, p, tls.NewLRUClientSessionCache(4), prof) {
		t.Fatal("second connection did not resume")
	}
}

func TestCacheUnusedWithoutPSK(t *testing.T) {
	p := testpeer.Start(t, nil)
	prof := testProfile(func() *ClientHelloSpec {
		s := testSpec(tls.VersionTLS13)
		s.Extensions = s.Extensions[:len(s.Extensions)-1]
		return s
	})
	if resumes(t, p, tls.NewLRUClientSessionCache(4), prof) {
		t.Fatal("resumed without a pre_shared_key extension")
	}
	if slices.Contains(p.Hellos()[1].Extensions, 41) {
		t.Fatal("second hello carries pre_shared_key")
	}
}

type emptyCache struct{}

func (emptyCache) Get(string) (*tls.ClientSessionState, bool) { return &tls.ClientSessionState{}, true }
func (emptyCache) Put(string, *tls.ClientSessionState)        {}

func TestSessionCacheEmptyEntry(t *testing.T) {
	p := testpeer.Start(t, nil)
	if resumes(t, p, emptyCache{}, tls13Profile()) {
		t.Fatal("resumed from an empty entry")
	}
}

func TestTLS12TicketWithoutCache(t *testing.T) {
	p := testpeer.Start(t, nil)
	prof := testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) })
	c, err := dialPeer(t, p, nil, prof)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
}
