package wiredin

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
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
