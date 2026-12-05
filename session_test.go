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

type countingCache struct {
	tls.ClientSessionCache
	puts int
}

func (c *countingCache) Put(key string, cs *tls.ClientSessionState) {
	c.puts++
	c.ClientSessionCache.Put(key, cs)
}

func TestResumptionScope(t *testing.T) {
	keys := func(c *tls.Config) { c.SetSessionTicketKeys([][32]byte{{1, 2, 3}}) }
	a, b := testpeer.Start(t, keys), testpeer.Start(t, keys)
	for _, c := range []struct {
		policy             ResumePolicy
		bResumes, aResumes bool
	}{
		{ResumePerHost, true, true},
		{ResumePerHostPort, false, true},
		{ResumeNever, false, false},
	} {
		cache := &countingCache{ClientSessionCache: tls.NewLRUClientSessionCache(8)}
		prof := tls13Profile()
		prof.Stack.Resumption = c.policy
		dial := func(p *testpeer.Peer) bool {
			cfg := p.ClientConfig()
			cfg.ClientSessionCache = cache
			conn, err := dialPeer(t, p, cfg, prof)
			if err != nil {
				t.Fatal(err)
			}
			echo(t, conn)
			defer conn.Close()
			return conn.ConnectionState().DidResume
		}
		dial(a)
		if got := dial(b); got != c.bResumes {
			t.Errorf("policy %d: other port resumed = %v", c.policy, got)
		}
		if got := dial(a); got != c.aResumes {
			t.Errorf("policy %d: same port resumed = %v", c.policy, got)
		}
		if c.policy == ResumeNever && cache.puts != 0 {
			t.Errorf("ResumeNever stored %d sessions", cache.puts)
		}
	}
}
