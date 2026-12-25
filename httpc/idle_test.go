package httpc

import (
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
)

// _soon outlasts the 1 ns idle limits below, and gives a timer that should not be there the
// time to fire.
const _soon = 20 * time.Millisecond

// pooled returns how many idle HTTP/1 connections and how many HTTP/2 connections c holds.
func pooled(c *Client) (h1s, h2s int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pools {
		h1s += len(p.idle)
		h2s += len(p.h2)
	}
	return h1s, h2s
}

func assertPooled(t *testing.T, c *Client, when string, wantH1, wantH2 int) {
	t.Helper()
	if h1s, h2s := pooled(c); h1s != wantH1 || h2s != wantH2 {
		t.Errorf("%s: %d HTTP/1 and %d HTTP/2 connections pooled, want %d and %d",
			when, h1s, h2s, wantH1, wantH2)
	}
}

// chromeIdle is Chrome's stack with sockets idle for too long at once.
func chromeIdle(h *wiredin.HTTPStack) { h.Conn.IdleTimeout = 1 }

func TestIdleOnSocketRequest(t *testing.T) {
	t.Run("a request that needs a socket sweeps every origin", func(t *testing.T) {
		leakCheck(t)
		a, b := startServer(t, "", nil, echo), startServer(t, "", nil, echo)
		c := newClient(t, preset(t, "chrome-158", chromeIdle))

		do(t, c, get(t, a.URL))
		time.Sleep(_soon)
		assertPooled(t, c, "past the limit, before a request", 1, 0)
		do(t, c, get(t, b.URL))
		eventually(t, "a's connection to close", func() bool { return a.closed.Load() == 1 })
		assertPooled(t, c, "after b's request", 1, 0)

		time.Sleep(_soon)
		do(t, c, get(t, b.URL))
		if n := b.opened.Load(); n != 2 {
			t.Errorf("b saw %d connections, want its idle one replaced", n)
		}
	})

	t.Run("a request through a proxy leaves the direct ones", func(t *testing.T) {
		leakCheck(t)
		s := startServer(t, "", nil, echo)
		dead := listen(t)
		proxy := mustURL(t, "http://"+dead.Addr().String())
		dead.Close()
		c := newClient(t, preset(t, "chrome-158", chromeIdle))

		do(t, c, get(t, s.URL))
		time.Sleep(_soon)
		req := get(t, s.URL)
		req.Proxy = proxy
		if _, err := c.Do(timeoutCtx(t), req); err == nil {
			t.Fatal("Do through a dead proxy = nil error")
		}
		assertPooled(t, c, "after a proxied request", 1, 0)
	})

	t.Run("a request on an open h2 connection sweeps nothing", func(t *testing.T) {
		leakCheck(t)
		plain := startServer(t, "", nil, echo)
		u, trust, conns := h2Server(t, func(s h2Stream) { s.respond("ok") })
		c := newClient(t, preset(t, "chrome-158", chromeIdle), trust)

		do(t, c, get(t, u))
		do(t, c, get(t, plain.URL))
		time.Sleep(_soon)
		do(t, c, get(t, u))
		assertPooled(t, c, "after the h2 request", 1, 1)

		// Nor does a sweep end the h2 connection, which has no idle limit.
		do(t, c, get(t, plain.URL))
		assertPooled(t, c, "after the h1 request", 1, 1)
		if n := conns.Load(); n != 1 {
			t.Errorf("h2 server saw %d connections, want 1", n)
		}
	})
}

func TestIdleOnRequest(t *testing.T) {
	leakCheck(t)
	plain := startServer(t, "", nil, echo)
	u, trust, conns := h2Server(t, func(s h2Stream) { s.respond("ok") })
	c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
		h.Conn.IdleTimeout, h.Conn.IdleCheck = 1, wiredin.IdleOnRequest
	}), trust)

	do(t, c, get(t, plain.URL))
	time.Sleep(_soon)
	assertPooled(t, c, "past the limit, before a request", 1, 0)
	do(t, c, get(t, u))
	assertPooled(t, c, "after another origin's request", 0, 1)
	time.Sleep(_soon)
	assertPooled(t, c, "past the h2 connection's limit", 0, 1)
	do(t, c, get(t, u))
	assertPooled(t, c, "after the h2 request", 0, 1)
	if n := conns.Load(); n != 2 {
		t.Errorf("h2 server saw %d connections, want its idle one replaced", n)
	}
}

// TestIdleCheckKeepsFresh checks that no check closes a connection within its limit.
func TestIdleCheckKeepsFresh(t *testing.T) {
	tests := []struct {
		name  string
		check wiredin.IdleCheck
	}{
		{name: "on timer", check: wiredin.IdleOnTimer},
		{name: "on socket request", check: wiredin.IdleOnSocketRequest},
		{name: "on request", check: wiredin.IdleOnRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			plain := startServer(t, "", nil, echo)
			u, trust, conns := h2Server(t, func(s h2Stream) { s.respond("ok") })
			c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
				h.Conn.IdleTimeout, h.Conn.IdleCheck = time.Hour, tt.check
			}), trust)
			for range 3 {
				do(t, c, get(t, plain.URL))
				do(t, c, get(t, u))
			}
			if h1s, h2s := plain.opened.Load(), conns.Load(); h1s != 1 || h2s != 1 {
				t.Errorf("servers saw %d HTTP/1 and %d HTTP/2 connections, want 1 and 1", h1s, h2s)
			}
		})
	}
}

func TestH2NoIdleTimeout(t *testing.T) {
	leakCheck(t)
	u, trust, conns := h2Server(t, func(s h2Stream) { s.respond("ok") })
	c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
		h.Conn.IdleTimeout = 1
		h.H2.Idle = &wiredin.H2Idle{NoTimeout: true}
	}), trust)
	for range 2 {
		do(t, c, get(t, u))
		time.Sleep(_soon)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("server saw %d connections, want 1 kept open", n)
	}
}

// TestCloseWithoutIdleTimer checks that a client whose connections no timer closes still
// closes all of them, goroutines included.
func TestCloseWithoutIdleTimer(t *testing.T) {
	tests := []struct {
		name  string
		close func(*Client)
	}{
		{name: "CloseIdle", close: (*Client).CloseIdle},
		{name: "Close", close: func(c *Client) { c.Close() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			plain := startServer(t, "", nil, echo)
			ended := make(chan (<-chan struct{}), 1)
			u, trust, _ := h2Server(t, func(s h2Stream) {
				s.respond("ok")
				ended <- s.done
			})
			c := newClient(t, preset(t, "chrome-158", nil), trust)
			do(t, c, get(t, plain.URL))
			do(t, c, get(t, u))
			assertPooled(t, c, "before", 1, 1)

			tt.close(c)
			assertPooled(t, c, "after", 0, 0)
			eventually(t, "the HTTP/1 connection to close", func() bool {
				return plain.closed.Load() == 1
			})
			select {
			case <-<-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the HTTP/2 connection is still open")
			}
		})
	}
}
