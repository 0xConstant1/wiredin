package wiredin

import (
	"bytes"
	"crypto/tls"
	"testing"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
	"github.com/0xConstant1/wiredin/testpeer"
)

// sharedTicketPeer is a server that resumes p's session for p.Ticket
// without ever having issued it, as a server sharing a key with the client
// does, and its own tickets as usual.
func sharedTicketPeer(t *testing.T, p SessionParams) *testpeer.Peer {
	t.Helper()
	gs := gotls.UNewSessionState(false, p.Version, p.CipherSuite, p.Secret, p.ExtMasterSecret, uint64(p.CreatedAt.Unix()), 0, 0)
	b, err := gs.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	state, err := tls.ParseSessionState(b)
	if err != nil {
		t.Fatal(err)
	}
	return testpeer.Start(t, func(c *tls.Config) {
		c.UnwrapSession = func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
			if bytes.Equal(identity, p.Ticket) {
				return state, nil
			}
			return c.DecryptTicket(identity, cs)
		}
	})
}

func TestNewSession(t *testing.T) {
	for _, c := range []struct {
		name string
		p    SessionParams
		prof Profile
	}{
		{"TLS 1.3", SessionParams{
			Ticket: []byte("shared ticket"), Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256,
			Secret: bytes.Repeat([]byte{1}, 32), CreatedAt: time.Now(), UseBy: time.Now().Add(time.Hour), AgeAdd: 12345,
		}, tls13Profile()},
		{"TLS 1.2", SessionParams{
			Ticket: []byte("shared ticket"), Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			Secret: bytes.Repeat([]byte{2}, 48), ExtMasterSecret: true, CreatedAt: time.Now(),
		}, testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) })},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := NewSession(c.p)
			if err != nil {
				t.Fatal(err)
			}
			peer := sharedTicketPeer(t, c.p)
			conn, err := dialPeer(t, peer, nil, c.prof, WithSession(s))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			echo(t, conn)
			st := conn.ConnectionState()
			if !st.DidResume {
				t.Fatal("did not resume the session")
			}
			if len(st.PeerCertificates) != 0 {
				t.Errorf("%d peer certificates on a session with none", len(st.PeerCertificates))
			}
		})
	}
}

// TestNewSessionKeepsTickets: a session resumed from parts stores the
// server's next ticket, which resumes in turn.
func TestNewSessionKeepsTickets(t *testing.T) {
	p := SessionParams{
		Ticket: []byte("shared ticket"), Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		Secret: bytes.Repeat([]byte{3}, 32), CreatedAt: time.Now(),
	}
	s, err := NewSession(p)
	if err != nil {
		t.Fatal(err)
	}
	peer := sharedTicketPeer(t, p)
	config := peer.ClientConfig()
	config.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	c, err := dialPeer(t, peer, config, tls13Profile(), WithSession(s))
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	c.Close()
	c, err = dialPeer(t, peer, config, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
	if !c.ConnectionState().DidResume {
		t.Error("the ticket from the resumed session did not resume")
	}
}

func TestNewSessionErrors(t *testing.T) {
	ok := SessionParams{Ticket: []byte{1}, Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, Secret: make([]byte, 32)}
	for name, f := range map[string]func(*SessionParams){
		"no ticket":            func(p *SessionParams) { p.Ticket = nil },
		"no secret":            func(p *SessionParams) { p.Secret = nil },
		"TLS 1.1":              func(p *SessionParams) { p.Version = tls.VersionTLS11 },
		"TLS 1.2 suite in 1.3": func(p *SessionParams) { p.CipherSuite = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 },
		"TLS 1.3 suite in 1.2": func(p *SessionParams) { p.Version = tls.VersionTLS12 },
	} {
		p := ok
		f(&p)
		if _, err := NewSession(p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := NewSession(ok); err != nil {
		t.Errorf("valid params: %v", err)
	}
}
