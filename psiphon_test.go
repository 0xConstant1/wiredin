package wiredin

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func noSessionIDProfile(version uint16) Profile {
	return testProfile(func() *ClientHelloSpec {
		s := testSpec(version)
		s.NoSessionID = true
		return s
	})
}

func TestNoSessionID(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		p := testpeer.Start(t, nil)
		_, wc := dialRecorded(t, p, noSessionIDProfile(version))
		_, stream := wc.all()
		if hello := records(t, stream)[0].payload; hello[38] != 0 {
			t.Errorf("%x: session ID of %d bytes", version, hello[38])
		}
	}
}

// TestNoSessionIDTicket: a hello offering a TLS 1.2 ticket keeps a session
// ID, which the server echoes to say it resumed.
func TestNoSessionIDTicket(t *testing.T) {
	p := testpeer.Start(t, nil)
	config := p.ClientConfig()
	config.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	prof := noSessionIDProfile(tls.VersionTLS12)
	for i := range 2 {
		c, err := dialPeer(t, p, config, prof)
		if err != nil {
			t.Fatal(err)
		}
		echo(t, c)
		if resumed := c.ConnectionState().DidResume; resumed != (i == 1) {
			t.Errorf("connection %d: resumed %v", i, resumed)
		}
		c.Close()
	}
}

func TestFixedPadding(t *testing.T) {
	p := testpeer.Start(t, nil)
	prof := testProfile(func() *ClientHelloSpec {
		s := testSpec(tls.VersionTLS13)
		s.Extensions = append([]Extension{&PaddingExtension{Length: 1000}}, s.Extensions...)
		return s
	})
	_, wc := dialRecorded(t, p, prof)
	_, stream := wc.all()
	h, err := parseWireHello(records(t, stream)[0].payload)
	if err != nil {
		t.Fatal(err)
	}
	if body, ok := h.ext(21); !ok || len(body) != 1000 {
		t.Errorf("padding of %d bytes", len(body))
	}
}

func TestPsiphonSpecJSON(t *testing.T) {
	s := testSpec(tls.VersionTLS12)
	s.NoSessionID = true
	s.Extensions = append([]Extension{&PaddingExtension{Length: 77}}, s.Extensions...)
	j, err := MarshalSpecJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalSpecJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	if !back.NoSessionID {
		t.Error("NoSessionID lost")
	}
	if p, ok := back.Extensions[0].(*PaddingExtension); !ok || p.Length != 77 {
		t.Errorf("padding came back as %#v", back.Extensions[0])
	}
}

func TestNoSessionIDWithSessionIDHook(t *testing.T) {
	p := testpeer.Start(t, nil)
	_, err := UClient(nil, p.ClientConfig(), noSessionIDProfile(tls.VersionTLS13), WithSessionID(func(HelloInfo) ([]byte, error) { return make([]byte, 32), nil }))
	if err == nil || !strings.Contains(err.Error(), "NoSessionID") {
		t.Errorf("got %v", err)
	}
}
