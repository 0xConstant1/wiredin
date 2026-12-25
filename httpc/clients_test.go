package httpc

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/0xConstant1/wiredin"
)

// TestHTTP11Required checks what each client does about a stream reset with
// HTTP_1_1_REQUIRED, and where its next request goes, as on the lab's port 8490.
func TestHTTP11Required(t *testing.T) {
	tests := []struct {
		name    string
		profile func(*testing.T) wiredin.Profile
		first   string // the body, or "" for an error
		second  string
		conns   int32
	}{
		{name: "chrome", first: "h1", second: "h1", conns: 2,
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "chrome-158", nil) }},
		{name: "firefox", first: "h1", second: "h2", conns: 2,
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "firefox-161", nil) }},
		{name: "curl", first: "h1", second: "h2", conns: 2, profile: curlProfile},
		{name: "safari", first: "h1", second: "h2", conns: 2,
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "safari-27", nil) }},
		{name: "dotnet", second: "h2", conns: 1,
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "dotnet-10", nil) }},
		{name: "okhttp", second: "h2", conns: 2,
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "okhttp-jvm-25", nil) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var streams atomic.Int32
			u, trust, conns := h2Server(t, func(s h2Stream) {
				if streams.Add(1) == 1 {
					_ = s.fr.WriteRSTStream(s.id, http2ErrCode(ErrCodeHTTP11Required))
					return
				}
				s.respond("h2")
			})
			c := newClient(t, tt.profile(t), trust)
			resp, err := c.Do(timeoutCtx(t), newReq(t, http.MethodPost, u, []byte("x")))
			got := ""
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				got = string(b)
			}
			if got != tt.first {
				t.Errorf("first request: body %q and error %v, want %q", got, err, tt.first)
			}
			if _, got := do(t, c, get(t, u)); got != tt.second {
				t.Errorf("second request went over %q, want %q", got, tt.second)
			}
			if n := conns.Load(); n != tt.conns {
				t.Errorf("server saw %d connections, want %d", n, tt.conns)
			}
		})
	}
}

// TestSafariRefused checks that Safari sends a request four times in all when the server
// refuses its stream, a POST too, and all on one connection (port 8485).
func TestSafariRefused(t *testing.T) {
	leakCheck(t)
	var streams atomic.Int32
	u, trust, conns := h2Server(t, func(s h2Stream) {
		streams.Add(1)
		_ = s.fr.WriteRSTStream(s.id, http2.ErrCodeRefusedStream)
	})
	c := newClient(t, preset(t, "safari-27", nil), trust)
	if resp, err := c.Do(timeoutCtx(t), newReq(t, http.MethodPost, u, []byte("x"))); err == nil {
		resp.Body.Close()
		t.Error("the request succeeded")
	}
	if s, n := streams.Load(), conns.Load(); s != 4 || n != 1 {
		t.Errorf("%d streams on %d connections, want 4 on 1", s, n)
	}
}

// TestOkHTTPReset checks that OkHttp leaves a connection whose stream the server reset, and
// sends the request again only when that connection had carried another (port 8498).
func TestOkHTTPReset(t *testing.T) {
	leakCheck(t)
	var (
		mu   sync.Mutex
		seen []int // the connection of each stream
	)
	u, trust, _ := h2Server(t, func(s h2Stream) {
		mu.Lock()
		seen = append(seen, s.conn)
		n := len(seen)
		mu.Unlock()
		if n == 1 || n == 3 {
			_ = s.fr.WriteRSTStream(s.id, http2ErrCode(ErrCodeInternal))
			return
		}
		s.respond("ok")
	})
	c := newClient(t, preset(t, "okhttp-jvm-25", nil), trust)
	if err := try(t, c, get(t, u)); err == nil {
		t.Error("reset on a new connection: Do = nil error, want no resend")
	}
	do(t, c, get(t, u))
	do(t, c, get(t, u))
	mu.Lock()
	defer mu.Unlock()
	if want := []int{0, 1, 1, 2}; !slices.Equal(seen, want) {
		t.Errorf("streams on connections %v, want %v", seen, want)
	}
}

// TestExpectationFailed checks that curl sends a request again without the Expect header it
// added once the server answers 417.
func TestExpectationFailed(t *testing.T) {
	tests := []struct {
		name   string
		caller bool // the caller asked for the header, so the 417 is the answer
		want   int
		heads  int
	}{
		{name: "client's header", want: 200, heads: 2},
		{name: "caller's header", caller: true, want: 417, heads: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var mu sync.Mutex
			var expects []string
			ln := listen(t)
			serveConns(t, ln, func(_ int, conn net.Conn) {
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				mu.Lock()
				expects = append(expects, req.Header.Get("Expect"))
				mu.Unlock()
				if req.Header.Get("Expect") != "" {
					_, _ = io.WriteString(conn,
						"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_, _ = io.WriteString(conn, _okH1)
			})
			p := curlProfile(t)
			e := *p.HTTP.Expect
			e.Above, e.Timeout = 4, time.Minute
			p.HTTP.Expect = &e
			req := newReq(t, http.MethodPost, "http://"+ln.Addr().String(), []byte("hello"))
			if tt.caller {
				req.Header = append(req.Header,
					wiredin.HeaderField{Name: "Expect", Value: "100-continue"})
			}
			resp, _ := do(t, newClient(t, p), req)
			if resp.StatusCode != tt.want {
				t.Errorf("status %d, want %d", resp.StatusCode, tt.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(expects) != tt.heads || expects[0] == "" || expects[len(expects)-1] != "" &&
				!tt.caller {
				t.Errorf("Expect headers %q, want %d requests, the last without", expects, tt.heads)
			}
		})
	}
}

// TestMaxAge checks that a request closes connections opened too long ago, however recently
// they were used.
func TestMaxAge(t *testing.T) {
	leakCheck(t)
	plain := startServer(t, "", nil, echo)
	u, trust, conns := h2Server(t, func(s h2Stream) { s.respond("ok") })
	c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
		h.Conn.IdleTimeout, h.Conn.IdleCheck = time.Hour, wiredin.IdleOnRequest
		h.Conn.MaxAge = 1
	}), trust)
	for range 2 {
		do(t, c, get(t, plain.URL))
		do(t, c, get(t, u))
		time.Sleep(_soon)
	}
	if h1s, h2s := plain.opened.Load(), conns.Load(); h1s != 2 || h2s != 2 {
		t.Errorf("servers saw %d and %d connections, want 2 and 2", h1s, h2s)
	}
}

// TestIdleCheckEvery checks that a second check within the interval closes nothing.
func TestIdleCheckEvery(t *testing.T) {
	leakCheck(t)
	s := startServer(t, "", nil, echo)
	c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
		h.Conn.IdleTimeout, h.Conn.IdleCheck = 1, wiredin.IdleOnRequest
		h.Conn.IdleCheckEvery = time.Hour
	}))
	for range 3 {
		do(t, c, get(t, s.URL))
		time.Sleep(_soon)
	}
	if n := s.opened.Load(); n != 1 {
		t.Errorf("server saw %d connections, want 1", n)
	}
}

// TestForgetRefusal checks that .NET offers h2 again once its pool for the origin emptied.
func TestForgetRefusal(t *testing.T) {
	leakCheck(t)
	var h hellos
	s := startServer(t, "h1", &tls.Config{GetConfigForClient: h.record}, echo)
	c := newClient(t, preset(t, "dotnet-10", func(h *wiredin.HTTPStack) {
		h.Conn.ForgetAfter = 500 * time.Millisecond
	}), s.trust())
	for _, pause := range []time.Duration{0, 0, 600 * time.Millisecond} {
		time.Sleep(pause)
		do(t, c, get(t, s.URL))
		c.CloseIdle()
	}
	got := h.get()
	if len(got) != 3 || len(got[0]) != 2 || len(got[1]) != 0 || len(got[2]) != 2 {
		t.Errorf("hellos offered %q, want h2, no ALPN, then h2 again", got)
	}
}

// TestNoSettingsFence checks that Firefox leaves the connection of its first HTTP/1.1
// fallback to that one request (port 8484).
func TestNoSettingsFence(t *testing.T) {
	leakCheck(t)
	cert, trust := selfSigned(t)
	ln := listen(t)
	var (
		mu     sync.Mutex
		protos []string
	)
	serveConns(t, ln, func(_ int, raw net.Conn) {
		conn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"},
		})
		if conn.Handshake() != nil {
			return
		}
		proto := conn.ConnectionState().NegotiatedProtocol
		mu.Lock()
		protos = append(protos, proto)
		mu.Unlock()
		if proto == "h2" { // no SETTINGS: a frame of another type comes first
			_, _ = conn.Write([]byte{0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		serveOK(conn)
	})
	c := newClient(t, preset(t, "firefox-161", nil), trust)
	for range 3 {
		do(t, c, get(t, "https://"+ln.Addr().String()))
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"h2", "http/1.1", "http/1.1"}; !slices.Equal(protos, want) {
		t.Errorf("connections spoke %q, want %q", protos, want)
	}
}

// probedConn logs the keep-alive periods its owner sets.
type probedConn struct {
	net.Conn
	mu  *sync.Mutex
	log *[]time.Duration
}

func (c probedConn) SetKeepAliveConfig(cfg net.KeepAliveConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	*c.log = append(*c.log, cfg.Idle)
	return nil
}

type probedDialer struct {
	mu  sync.Mutex
	log []time.Duration
}

func (d *probedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	nc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return probedConn{Conn: nc, mu: &d.mu, log: &d.log}, nil
}

// TestLongKeepAlive checks that a connection whose request takes long goes over to the long
// probes, that the next request brings the short ones back, and that a parked connection
// keeps what it has.
func TestLongKeepAlive(t *testing.T) {
	leakCheck(t)
	s := startServer(t, "", nil, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "slow") {
			time.Sleep(300 * time.Millisecond)
		}
	})
	var d probedDialer
	c := newClient(t, preset(t, "firefox-161", func(h *wiredin.HTTPStack) {
		h.Conn.LongKeepAlive = &wiredin.LongKeepAlive{
			After: 100 * time.Millisecond, Idle: time.Hour,
		}
	}), WithDialer(&d))
	do(t, c, get(t, s.URL))
	time.Sleep(200 * time.Millisecond)
	do(t, c, get(t, s.URL+"/slow"))
	do(t, c, get(t, s.URL))
	d.mu.Lock()
	defer d.mu.Unlock()
	want := []time.Duration{time.Hour, 10 * time.Second}
	if got := d.log[max(0, len(d.log)-2):]; !slices.Equal(got, want) || len(d.log) > 3 {
		t.Errorf("keep-alive periods %v, want them to end in %v", d.log, want)
	}
}

// TestHangup checks what each client does about a parked connection once the server closed its
// side of it, before and at the next request, as on the lab's port 8497.
func TestHangup(t *testing.T) {
	type end struct {
		requests int // after the server's close
		reset    bool
	}
	tests := []struct {
		preset string
		atOnce bool
		want   end
	}{
		{preset: "dotnet-10"},
		{preset: "firefox-161", atOnce: true},
		{preset: "chrome-158", want: end{reset: true}},
		{preset: "okhttp-jvm-25", want: end{requests: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			ends := make(chan end, 1)
			ln := listen(t)
			serveConns(t, ln, func(n int, conn net.Conn) {
				if n > 0 {
					serveOK(conn)
					return
				}
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, _okH1)
				_ = conn.(*net.TCPConn).CloseWrite()
				var e end
				for {
					_, err := http.ReadRequest(br)
					if err != nil {
						e.reset = !errors.Is(err, io.EOF)
						ends <- e
						return
					}
					e.requests++
				}
			})
			u := "http://" + ln.Addr().String()
			c := newClient(t, preset(t, tt.preset, nil))
			do(t, c, get(t, u))
			var got end
			select {
			case got = <-ends:
				if !tt.atOnce {
					t.Error("connection ended before the next request")
				}
			case <-time.After(200 * time.Millisecond):
				if tt.atOnce {
					t.Error("connection is still open 200 ms after the server's close")
				}
			}
			do(t, c, get(t, u))
			if !tt.atOnce {
				got = <-ends
			}
			if got != tt.want {
				t.Errorf("connection ended with %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestCloseResets checks how Safari ends an HTTP/1 connection: a reset when it is the first to,
// and a FIN after the server's.
func TestCloseResets(t *testing.T) {
	tests := []struct {
		name  string
		first bool // the server closes first
	}{{name: "idle"}, {name: "after the server's close", first: true}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			end := make(chan error, 1)
			ln := listen(t)
			serveConns(t, ln, func(_ int, conn net.Conn) {
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, _okH1)
				if tt.first {
					_ = conn.(*net.TCPConn).CloseWrite()
				}
				_, err := br.ReadByte()
				end <- err
			})
			c := newClient(t, preset(t, "safari-27", func(h *wiredin.HTTPStack) {
				if !tt.first {
					h.Conn.IdleTimeout = _soon
				}
			}))
			do(t, c, get(t, "http://"+ln.Addr().String()))
			if err := <-end; errors.Is(err, io.EOF) != tt.first {
				t.Errorf("connection ended with %v; want a FIN: %v", err, tt.first)
			}
		})
	}
}

// TestLastNotifies checks that Safari alone sends an alert ahead of its FIN after a response that
// says Connection: close (ports 8477 and 8482).
func TestLastNotifies(t *testing.T) {
	for name, want := range map[string]bool{"safari-27": true, "chrome-158": false} {
		t.Run(name, func(t *testing.T) {
			leakCheck(t)
			cert, trust := selfSigned(t)
			ln := listen(t)
			left := make(chan int, 1)
			serveConns(t, ln, func(_ int, raw net.Conn) {
				// What the client writes after its request is its last record or none.
				counted := &countedConn{Conn: raw}
				conn := tls.Server(counted, &tls.Config{Certificates: []tls.Certificate{cert}})
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				before := counted.read
				_, _ = io.WriteString(conn,
					"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
				_, _ = io.Copy(io.Discard, conn)
				left <- counted.read - before
			})
			c := newClient(t, preset(t, name, nil), trust)
			do(t, c, get(t, "https://"+ln.Addr().String()))
			if n := <-left; (n > 0) != want {
				t.Errorf("%d octets after the request, want an alert: %v", n, want)
			}
		})
	}
}

// countedConn counts the octets read from a connection.
type countedConn struct {
	net.Conn
	read int
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read += n
	return n, err
}

// lingerDialer dials TCP and notes whether a connection was set to reset as it closes.
type lingerDialer struct{ reset atomic.Bool }

type lingerConn struct {
	*net.TCPConn
	d *lingerDialer
}

func (d *lingerDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	nc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return lingerConn{TCPConn: nc.(*net.TCPConn), d: d}, nil
}

func (c lingerConn) SetLinger(sec int) error {
	c.d.reset.Store(sec == 0)
	return c.TCPConn.SetLinger(sec)
}

// TestCloseResetsH2 checks that Safari resets an idle h2 connection too, and that Chrome does not.
func TestCloseResetsH2(t *testing.T) {
	for name, want := range map[string]bool{"safari-27": true, "chrome-158": false} {
		t.Run(name, func(t *testing.T) {
			leakCheck(t)
			u, trust, _ := h2Server(t, func(s h2Stream) { s.respond("ok") })
			var d lingerDialer
			c := newClient(t, preset(t, name, nil), trust, WithDialer(&d))
			do(t, c, get(t, u))
			c.CloseIdle()
			if got := d.reset.Load(); got != want {
				t.Errorf("reset = %v, want %v", got, want)
			}
		})
	}
}

// TestHangupUnseenPost checks that OkHttp looks at a connection idle for long before a POST.
func TestHangupUnseenPost(t *testing.T) {
	c := newClient(t, preset(t, "okhttp-jvm-25", nil))
	fresh, old := &conn1{parkedAt: time.Now()}, &conn1{parkedAt: time.Now().Add(-_unseenIdle)}
	if !c.unseen(fresh, http.MethodPost) || !c.unseen(old, http.MethodGet) ||
		c.unseen(old, http.MethodPost) {
		t.Error("unseen is not true for all but a POST on an old connection")
	}
}

// TestWatchedConnReused checks that watching a parked connection leaves it fit for more.
func TestWatchedConnReused(t *testing.T) {
	leakCheck(t)
	u, conns := h1Server(t, func(_, _ int) string { return _okH1 })
	c := newClient(t, preset(t, "firefox-161", nil))
	for range 5 {
		do(t, c, get(t, u))
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("server saw %d connections, want 1", n)
	}
}

// TestHeldBodyRetires checks that OkHttp leaves an h2 connection after a request on it gave up
// waiting for its 100 (Continue), and keeps it after one that only timed out (port 8478).
func TestHeldBodyRetires(t *testing.T) {
	for _, tt := range []struct {
		name  string
		held  bool
		conns int32
	}{{"held body", true, 2}, {"slow answer", false, 1}} {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var streams atomic.Int32
			u, trust, conns := h2Server(t, func(s h2Stream) {
				if streams.Add(1) > 1 {
					s.respond("ok")
				}
			})
			c := newClient(t, preset(t, "okhttp-jvm-25", nil), trust)
			req := newReq(t, http.MethodPost, u, []byte("x"))
			if tt.held {
				req.Header = append(req.Header, Field{Name: "Expect", Value: "100-continue"})
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			if _, err := c.Do(ctx, req); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Do = %v, want context.DeadlineExceeded", err)
			}
			do(t, c, get(t, u))
			if n := conns.Load(); n != tt.conns {
				t.Errorf("server saw %d connections, want %d", n, tt.conns)
			}
		})
	}
}

// TestHangupH2 checks which clients answer the server's close of an h2 connection with a
// GOAWAY (port 8496).
func TestHangupH2(t *testing.T) {
	for name, want := range map[string]bool{
		"chrome-158": false, "dotnet-10": false, "firefox-161": true, "okhttp-jvm-25": true,
	} {
		t.Run(name, func(t *testing.T) {
			leakCheck(t)
			cert, trust := selfSigned(t)
			ln := listen(t)
			goAways := make(chan int, 1)
			serveConns(t, ln, func(_ int, raw net.Conn) {
				conn := tls.Server(raw, &tls.Config{
					Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
				})
				_, _ = io.ReadFull(conn, make([]byte, len(http2.ClientPreface)))
				fr := http2.NewFramer(conn, conn)
				_ = fr.WriteSettings()
				n := 0
				for {
					f, err := fr.ReadFrame()
					if err != nil {
						goAways <- n
						return
					}
					switch f := f.(type) {
					case *http2.HeadersFrame:
						h2Stream{id: f.StreamID, fr: fr}.respond("ok")
						_ = conn.CloseWrite()
					case *http2.GoAwayFrame:
						n++
					}
				}
			})
			c := newClient(t, preset(t, name, nil), trust)
			do(t, c, get(t, "https://"+ln.Addr().String()))
			if n := <-goAways; (n == 1) != want || n > 1 {
				t.Errorf("client sent %d GOAWAYs, want one: %v", n, want)
			}
		})
	}
}
