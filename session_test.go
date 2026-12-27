package wiredin

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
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

// TestResumedTicketExtension checks that Firefox's hello drops session_ticket where it offers a
// TLS 1.3 session, and that Chrome's keeps it, as in the lab.
func TestResumedTicketExtension(t *testing.T) {
	for name, want := range map[string]bool{"firefox-161": false, "chrome-158": true} {
		prof, err := Preset(name)
		if err != nil {
			t.Fatal(err)
		}
		p := testpeer.Start(t, nil)
		if !resumes(t, p, tls.NewLRUClientSessionCache(4), prof) {
			t.Errorf("%s: second connection did not resume", name)
		}
		hellos := p.Hellos()
		if !slices.Contains(hellos[0].Extensions, 35) {
			t.Errorf("%s: the first hello has no session_ticket", name)
		}
		if got := slices.Contains(hellos[1].Extensions, 35); got != want {
			t.Errorf("%s: the resumed hello has session_ticket %v, want %v", name, got, want)
		}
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

type statesCache struct {
	tls.ClientSessionCache
	extra [][][]byte
}

func (c *statesCache) Put(key string, cs *tls.ClientSessionState) {
	if _, st, err := cs.ResumptionState(); err == nil && st != nil {
		c.extra = append(c.extra, st.Extra)
	}
	c.ClientSessionCache.Put(key, cs)
}

func TestResumeLenientCertificate(t *testing.T) {
	b, err := os.ReadFile("internal/gotls/testdata/uextra/negserial.pem")
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("negserial.pem")
	}
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		for _, lenient := range []bool{true, false} {
			for _, insecure := range []bool{true, false} {
				p := testpeer.Start(t, func(c *tls.Config) {
					if lenient {
						cert := c.Certificates[0]
						cert.Certificate = append(slices.Clone(cert.Certificate), blk.Bytes)
						c.Certificates = []tls.Certificate{cert}
					}
				})
				cache := &statesCache{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
				cfg := p.ClientConfig()
				cfg.InsecureSkipVerify = insecure
				cfg.ClientSessionCache = cache
				prof := testProfile(func() *ClientHelloSpec { return testSpec(v) })
				var resumed bool
				for range 2 {
					c, err := dialPeer(t, p, cfg, prof)
					if err != nil {
						t.Fatal(err)
					}
					echo(t, c)
					resumed = c.ConnectionState().DidResume
					if resumed && !slices.ContainsFunc(c.ConnectionState().PeerCertificates, func(x *x509.Certificate) bool { return bytes.Equal(x.Raw, blk.Bytes) }) == lenient {
						t.Errorf("%x lenient %v: resumed session lost the server's chain", v, lenient)
					}
					c.Close()
				}
				if !resumed {
					t.Errorf("%x lenient %v insecure %v: did not resume", v, lenient, insecure)
				}
				for _, extra := range cache.extra {
					tagged := len(extra) == 1 && bytes.HasPrefix(extra[0], []byte("wiredin-lenient-v1"))
					if tagged != lenient || (!lenient && len(extra) != 0) {
						t.Errorf("%x lenient %v: stored Extra %q", v, lenient, extra)
					}
				}
			}
		}
	}
}

type lastCache struct {
	tls.ClientSessionCache
	last *tls.ClientSessionState
	puts int
}

func (c *lastCache) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		c.last, c.puts = cs, c.puts+1
	}
	c.ClientSessionCache.Put(key, cs)
}

func TestWithSession(t *testing.T) {
	p := testpeer.Start(t, nil)
	saved := &lastCache{ClientSessionCache: tls.NewLRUClientSessionCache(1)}
	cfg := p.ClientConfig()
	cfg.ClientSessionCache = saved
	c, err := dialPeer(t, p, cfg, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	c.Close()
	if saved.last == nil {
		t.Fatal("no session to inject")
	}

	// With no cache at all, the injected session is offered.
	c, err = dialPeer(t, p, p.ClientConfig(), tls13Profile(), WithSession(saved.last))
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	if !c.ConnectionState().DidResume {
		t.Error("did not resume the injected session")
	}
	c.Close()

	// The injected session wins over the cache's, and new tickets still reach the cache.
	other := &lastCache{ClientSessionCache: emptyCache{}}
	cfg = p.ClientConfig()
	cfg.ClientSessionCache = other
	c, err = dialPeer(t, p, cfg, tls13Profile(), WithSession(saved.last))
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	if !c.ConnectionState().DidResume || other.puts == 0 {
		t.Errorf("resumed %v, %d tickets stored", c.ConnectionState().DidResume, other.puts)
	}
	c.Close()
}

// TestTLS12SessionNeedsSameEMS checks that a TLS 1.2 session made with
// extended_master_secret is not offered by a hello without it, which a
// server would abort (RFC 7627, Section 5.3).
func TestTLS12SessionNeedsSameEMS(t *testing.T) {
	p := testpeer.Start(t, nil)
	saved := &lastCache{ClientSessionCache: tls.NewLRUClientSessionCache(1)}
	cfg := p.ClientConfig()
	cfg.ClientSessionCache = saved
	withEMS := testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) })
	c, err := dialPeer(t, p, cfg, withEMS)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	c.Close()
	if saved.last == nil {
		t.Fatal("no session")
	}
	withoutEMS := testProfile(func() *ClientHelloSpec {
		s := testSpec(tls.VersionTLS12)
		s.Extensions = slices.DeleteFunc(s.Extensions, func(e Extension) bool {
			_, ok := e.(*ExtendedMasterSecretExtension)
			return ok
		})
		return s
	})
	for _, c := range []struct {
		prof   Profile
		offers bool
	}{{withEMS, true}, {withoutEMS, false}} {
		conn, wc := dialRecorded(t, p, c.prof, WithSession(saved.last))
		_, stream := wc.all()
		h, err := parseWireHello(stream[:5+(int(stream[3])<<8|int(stream[4]))]) // the hello's record
		if err != nil {
			t.Fatal(err)
		}
		ticket, _ := h.ext(35)
		if offered := len(ticket) > 0; offered != c.offers || conn.ConnectionState().DidResume != c.offers {
			t.Errorf("EMS %v: ticket offered %v, resumed %v", c.offers, offered, conn.ConnectionState().DidResume)
		}
	}
}

func TestWithSessionErrors(t *testing.T) {
	p := testpeer.Start(t, nil)
	noPSK := testProfile(func() *ClientHelloSpec {
		s := testSpec(tls.VersionTLS13)
		s.Extensions = s.Extensions[:len(s.Extensions)-1]
		return s
	})
	cs := &tls.ClientSessionState{}
	if _, err := UClient(nil, p.ClientConfig(), noPSK, WithSession(cs)); err == nil {
		t.Error("took a session for a hello that cannot offer one")
	}
	cfg := p.ClientConfig()
	cfg.SessionTicketsDisabled = true
	if _, err := UClient(nil, cfg, tls13Profile(), WithSession(cs)); err == nil {
		t.Error("took a session with SessionTicketsDisabled")
	}
}
