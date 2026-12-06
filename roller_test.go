package wiredin

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func tls12Profile() Profile {
	return testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) })
}

func TestRollerFallsBack(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 })
	r := NewRoller(tls12Profile(), Chrome())
	for i := range 2 {
		before := len(p.Hellos())
		c, err := r.Dial(context.Background(), "tcp", p.Addr, p.ClientConfig())
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		echo(t, c)
		c.Close()
		if n := len(p.Hellos()) - before; i == 1 && n != 1 {
			t.Errorf("second dial sent %d hellos, want 1", n)
		} else if i == 0 && n != 2 {
			t.Errorf("first dial sent %d hellos, want 2", n)
		}
	}
}

func TestRollerAllFail(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 })
	bad := testProfile(func() *ClientHelloSpec {
		s := testSpec(tls.VersionTLS13)
		s.Extensions = s.Extensions[:3]
		s.Extensions = append(s.Extensions, &KeyShareExtension{Groups: []tls.CurveID{tls.X25519}})
		return s
	})
	_, err := NewRoller(tls12Profile(), bad).Dial(context.Background(), "tcp", p.Addr, p.ClientConfig())
	if err == nil || !strings.Contains(err.Error(), "does not offer") {
		t.Errorf("err = %v, want the last profile's error", err)
	}
	if _, err := NewRoller().Dial(context.Background(), "tcp", p.Addr, p.ClientConfig()); err == nil {
		t.Error("a roller with no profiles dialled")
	}
}

func TestRollerStopsOnDialError(t *testing.T) {
	r := NewRoller(tls12Profile(), Chrome(), Firefox())
	dials := 0
	r.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		return nil, errors.New("connection refused")
	}
	if _, err := r.Dial(context.Background(), "tcp", "127.0.0.1:1", nil); err == nil || dials != 1 {
		t.Errorf("err = %v after %d dials, want one failed dial", err, dials)
	}
}

func TestRollerOptions(t *testing.T) {
	p := testpeer.Start(t, nil)
	cfg := p.ClientConfig()
	cfg.ServerName = "example.com"
	if _, err := NewRoller(Chrome()).Dial(context.Background(), "tcp", p.Addr, cfg); err == nil {
		t.Fatal("dial verified a name the certificate lacks")
	}
	r := NewRoller(Chrome()).WithOptions(WithServerNameToVerify("peer.test"))
	c, err := r.Dial(context.Background(), "tcp", p.Addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestRollerForgets(t *testing.T) {
	r := NewRoller(Chrome())
	for i := range rollerMaxAddrs + 1 {
		r.remember("tcp 10.0.0.1:"+strconv.Itoa(i), 0)
	}
	if len(r.working) > rollerMaxAddrs {
		t.Errorf("roller remembers %d addresses", len(r.working))
	}

	p := testpeer.Start(t, func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 })
	r = NewRoller(tls12Profile(), Chrome())
	c, err := r.Dial(context.Background(), "tcp", p.Addr, p.ClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	r.profiles[1] = tls12Profile()
	if _, err := r.Dial(context.Background(), "tcp", p.Addr, p.ClientConfig()); err == nil {
		t.Fatal("both TLS 1.2 profiles connected to a TLS 1.3 server")
	}
	if _, ok := r.working["tcp "+p.Addr]; ok {
		t.Error("a failing profile is still remembered")
	}
}
