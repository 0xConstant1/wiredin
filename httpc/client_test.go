package httpc

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/0xConstant1/wiredin"
)

func TestGetAndPost(t *testing.T) {
	tests := []struct {
		name      string
		preset    string
		tlsMode   string
		wantProto Proto
	}{
		{name: "h1 plain", preset: "okhttp-jvm-25", wantProto: ProtoHTTP11},
		{name: "h1 tls", preset: "dotnet-10", tlsMode: "h1", wantProto: ProtoHTTP11},
		{name: "h2 dotnet", preset: "dotnet-10", tlsMode: "h2", wantProto: ProtoH2},
		{name: "h2 okhttp", preset: "okhttp-jvm-25", tlsMode: "h2", wantProto: ProtoH2},
		{name: "http/1.0", preset: "openssl-3.5", wantProto: ProtoHTTP10},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, tt.tlsMode, nil, echo)
			c := newClient(t, preset(t, tt.preset, nil), s.trust())

			for _, method := range []string{http.MethodGet, http.MethodPost} {
				var body []byte
				if method == http.MethodPost {
					body = []byte("hello")
				}
				req, err := NewRequest(method, s.URL+"/echo?q=1",
					[]Field{{Name: "X-Test", Value: "1"}}, body)
				if err != nil {
					t.Fatal(err)
				}
				resp, got := do(t, c, req)
				if resp.StatusCode != http.StatusOK || got != string(body) {
					t.Errorf("%s: %d %q, want 200 %q", method, resp.StatusCode, got, body)
				}
				if resp.Proto != tt.wantProto {
					t.Errorf("%s: Proto = %v, want %v", method, resp.Proto, tt.wantProto)
				}
				if (resp.TLS != nil) != (tt.tlsMode != "") {
					t.Errorf("%s: TLS = %v, want set only over https", method, resp.TLS)
				}
				i := slices.IndexFunc(resp.Header, func(f Field) bool {
					return strings.EqualFold(f.Name, "X-Method")
				})
				if i < 0 || resp.Header[i].Value != method {
					t.Errorf("%s: header = %v, want X-Method: %s", method, resp.Header, method)
				}
			}
		})
	}
}

func TestH1ReuseAndIdleExpiry(t *testing.T) {
	leakCheck(t)
	const idle = 200 * time.Millisecond
	s := startServer(t, "", nil, echo)
	c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
		h.Conn.IdleTimeout = idle
	}))

	do(t, c, get(t, s.URL))
	do(t, c, get(t, s.URL))
	parked := time.Now()
	if n := s.opened.Load(); n != 1 {
		t.Fatalf("server saw %d connections, want 1 reused", n)
	}

	eventually(t, "the idle close", func() bool { return s.closed.Load() == 1 })
	if elapsed := time.Since(parked); elapsed < idle-20*time.Millisecond {
		t.Errorf("closed after %v, before the idle timeout %v", elapsed, idle)
	}
	do(t, c, get(t, s.URL))
	if n := s.opened.Load(); n != 2 {
		t.Errorf("server saw %d connections, want a new one after the idle close", n)
	}
}

func TestIdleTimeoutZeroClosesAfterEachResponse(t *testing.T) {
	noIdle := func(h *wiredin.HTTPStack) { h.Conn.IdleTimeout = 0 }
	tests := []struct {
		name    string
		profile func(t *testing.T) wiredin.Profile
		tlsMode string
	}{
		{
			name: "urllib",
			profile: func(t *testing.T) wiredin.Profile {
				return preset(t, "python-urllib-3.14", nil)
			},
		},
		{
			name:    "keep-alive h1",
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "dotnet-10", noIdle) },
		},
		{
			name:    "h2",
			profile: func(t *testing.T) wiredin.Profile { return preset(t, "dotnet-10", noIdle) },
			tlsMode: "h2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, tt.tlsMode, nil, echo)
			c := newClient(t, tt.profile(t), s.trust())

			do(t, c, get(t, s.URL))
			eventually(t, "the first connection to close", func() bool {
				return s.closed.Load() == 1
			})
			do(t, c, get(t, s.URL))
			if n := s.opened.Load(); n != 2 {
				t.Errorf("server saw %d connections, want one per request", n)
			}
		})
	}
}

func TestH2BurstSharesOneDial(t *testing.T) {
	leakCheck(t)
	const n = 8
	var (
		arrived sync.WaitGroup
		all     = make(chan struct{})
	)
	arrived.Add(n)
	go func() {
		arrived.Wait()
		close(all)
	}()
	s := startServer(t, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		arrived.Done()
		select {
		case <-all:
		case <-time.After(5 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		echo(w, r)
	})
	c := newClient(t, preset(t, "dotnet-10", nil), s.trust())

	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			resp, err := c.Do(timeoutCtx(t), get(t, s.URL))
			if err != nil {
				t.Errorf("Do: %v", err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.Proto != ProtoH2 {
				t.Errorf("got %d over %v, want 200 over h2, all in flight at once",
					resp.StatusCode, resp.Proto)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
		})
	}
	wg.Wait()
	if got := s.opened.Load(); got != 1 {
		t.Errorf("server saw %d connections, want 1", got)
	}
}

func TestRefusalLatch(t *testing.T) {
	tests := []struct {
		name       string
		preset     string
		wantSecond []string
	}{
		{name: "no ALPN after refusal", preset: "dotnet-10", wantSecond: nil},
		{name: "keeps offering", preset: "okhttp-jvm-25", wantSecond: []string{"h2", "http/1.1"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var h hellos
			s := startServer(t, "h1", &tls.Config{GetConfigForClient: h.record}, echo)
			c := newClient(t, preset(t, tt.preset, nil), s.trust())

			for range 2 {
				resp, _ := do(t, c, get(t, s.URL))
				if resp.Proto != ProtoHTTP11 {
					t.Errorf("Proto = %v, want HTTP/1.1", resp.Proto)
				}
				c.CloseIdle()
			}
			got := h.get()
			want := [][]string{{"h2", "http/1.1"}, tt.wantSecond}
			if len(got) != 2 || !slices.Equal(got[0], want[0]) || !slices.Equal(got[1], want[1]) {
				t.Errorf("hellos offered %q, want %q", got, want)
			}
		})
	}
}

func TestRefusedStreamIsResent(t *testing.T) {
	leakCheck(t)
	var streams atomic.Int32
	u, trust, conns := h2Server(t, func(s h2Stream) {
		if streams.Add(1) == 1 {
			_ = s.fr.WriteRSTStream(s.id, http2ErrCode(ErrCodeRefusedStream))
			return
		}
		s.respond("ok")
	})
	c := newClient(t, preset(t, "dotnet-10", nil), trust)

	if _, got := do(t, c, get(t, u)); got != "ok" {
		t.Errorf("body = %q, want ok", got)
	}
	if n := streams.Load(); n != 2 {
		t.Errorf("server saw %d streams, want the refused one resent", n)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("server saw %d connections, want the resend on the same one", n)
	}
}

// TestRefusedResendBudget checks how often each client sends a request the server keeps
// refusing, and on how many connections, as on the lab's port 8485.
func TestRefusedResendBudget(t *testing.T) {
	perCause := func(h *wiredin.HTTPStack) { h.Conn.Retry = wiredin.RetryPolicy{} }
	tests := []struct {
		name     string
		preset   string
		edit     func(*wiredin.HTTPStack)
		refusals int32
		streams  int32
		conns    int32 // after a second request that is answered
		wantErr  bool
	}{
		{name: "default", preset: "dotnet-10", edit: perCause, refusals: 100, streams: 6,
			conns: 1, wantErr: true},
		{name: "default answered in time", preset: "dotnet-10", edit: perCause, refusals: 3,
			streams: 4, conns: 1},
		{name: "dotnet", preset: "dotnet-10", refusals: 100, streams: 4, conns: 1, wantErr: true},
		{name: "chrome", preset: "chrome-158", refusals: 100, streams: 3, conns: 1, wantErr: true},
		{name: "firefox", preset: "firefox-161", refusals: 100, streams: 10, conns: 1,
			wantErr: true},
		{name: "okhttp gives the connection up", preset: "okhttp-jvm-25", refusals: 100,
			streams: 2, conns: 2, wantErr: true},
		{name: "okhttp after one", preset: "okhttp-jvm-25", refusals: 1, streams: 2, conns: 1},
		{name: "okhttp 5 on the connection it opened", preset: "android-16", refusals: 1,
			streams: 1, conns: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var (
				streams atomic.Int32
				answer  atomic.Bool
			)
			u, trust, conns := h2Server(t, func(s h2Stream) {
				if streams.Add(1) <= tt.refusals && !answer.Load() {
					_ = s.fr.WriteRSTStream(s.id, http2ErrCode(ErrCodeRefusedStream))
					return
				}
				s.respond("ok")
			})
			c := newClient(t, preset(t, tt.preset, tt.edit), trust)

			err := try(t, c, get(t, u))
			se, refused := errors.AsType[*StreamError](err)
			if got := refused && se.Code == ErrCodeRefusedStream; got != tt.wantErr {
				t.Errorf("Do error = %v, want a REFUSED_STREAM error: %v", err, tt.wantErr)
			}
			if n := streams.Load(); n != tt.streams {
				t.Errorf("server saw %d streams, want %d", n, tt.streams)
			}
			answer.Store(true)
			do(t, c, get(t, u))
			if n := conns.Load(); n != tt.conns {
				t.Errorf("server saw %d connections, want %d", n, tt.conns)
			}
		})
	}
}

// TestNoSettings asks an origin whose h2 connections never begin with SETTINGS, as the lab's
// port 8484 does: Firefox turns to HTTP/1.1 for good, and Chrome does not care.
func TestNoSettings(t *testing.T) {
	tests := []struct {
		preset string
		protos []Proto // of two requests, or none when the first fails
	}{
		{preset: "firefox-161", protos: []Proto{ProtoHTTP11, ProtoHTTP11}},
		{preset: "chrome-158", protos: []Proto{ProtoH2, ProtoH2}},
		{preset: "okhttp-jvm-25"},
	}
	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			cert, trust := selfSigned(t)
			ln := listen(t)
			cfg := &tls.Config{
				Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"},
			}
			serveConns(t, ln, func(_ int, raw net.Conn) {
				conn := tls.Server(raw, cfg)
				defer conn.Close()
				if conn.Handshake() == nil {
					serveNoSettings(conn)
				}
			})
			c := newClient(t, preset(t, tt.preset, nil), trust)
			u := "https://" + ln.Addr().String()
			if tt.protos == nil {
				err := try(t, c, get(t, u))
				if ce, ok := errors.AsType[*ConnError](err); !ok || ce.Cause != wiredin.CausePreface {
					t.Errorf("Do error = %v, want a ConnError over the preface", err)
				}
				return
			}
			for i, want := range tt.protos {
				resp, body := do(t, c, get(t, u))
				if resp.Proto != want || body != "ok" {
					t.Errorf("request %d: %q over %v, want ok over %v", i, body, resp.Proto, want)
				}
			}
		})
	}
}

// serveNoSettings answers every request on conn with "ok", over HTTP/2 without a SETTINGS
// frame.
func serveNoSettings(conn *tls.Conn) {
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		br := bufio.NewReader(conn)
		for {
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(conn, _okH1)
		}
	}
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(conn, conn)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if f, ok := f.(*http2.HeadersFrame); ok {
			h2Stream{id: f.StreamID, fr: fr}.respond("ok")
		}
	}
}

func TestGoAwayIsResent(t *testing.T) {
	leakCheck(t)
	u, trust, conns := h2Server(t, func(s h2Stream) {
		if s.conn == 0 {
			_ = s.fr.WriteGoAway(0, http2ErrCode(ErrCodeNo), nil)
			return
		}
		s.respond("ok")
	})
	c := newClient(t, preset(t, "okhttp-jvm-25", nil), trust)

	if _, got := do(t, c, get(t, u)); got != "ok" {
		t.Errorf("body = %q, want ok", got)
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("server saw %d connections, want the resend on a new one", n)
	}
}

func TestDrainedConnectionClose(t *testing.T) {
	tests := []struct {
		name   string
		preset string
		// wantOpen: the drained connection stays open until the next request.
		wantOpen bool
	}{
		{name: "close when the last stream ends", preset: "dotnet-10"},
		{name: "close on the next request", preset: "okhttp-jvm-25", wantOpen: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			first := make(chan (<-chan struct{}), 1)
			u, trust, conns := h2Server(t, func(s h2Stream) {
				s.respond("ok")
				if s.conn == 0 {
					_ = s.fr.WriteGoAway(s.id, http2ErrCode(ErrCodeNo), nil)
					first <- s.done
				}
			})
			c := newClient(t, preset(t, tt.preset, nil), trust)

			do(t, c, get(t, u))
			done := <-first
			select {
			case <-done:
				if tt.wantOpen {
					t.Fatal("the drained connection closed before the next request")
				}
			case <-time.After(200 * time.Millisecond):
				if !tt.wantOpen {
					t.Fatal("the drained connection is still open after its last stream")
				}
			}
			do(t, c, get(t, u))
			eventually(t, "the drained connection closed", func() bool {
				select {
				case <-done:
					return true
				default:
					return false
				}
			})
			if n := conns.Load(); n != 2 {
				t.Errorf("server saw %d connections, want 2", n)
			}
		})
	}
}

// oneShot is a body that opens once, as a stream that cannot be read again.
type oneShot struct{ opens atomic.Int32 }

func (b *oneShot) open() (io.ReadCloser, error) {
	if b.opens.Add(1) > 1 {
		return nil, ErrBodyNotReplayable
	}
	return io.NopCloser(strings.NewReader("data")), nil
}

func TestStaleConnectionResend(t *testing.T) {
	unanswered := wiredin.Resend{Mode: wiredin.RetryUnanswered}
	tests := []struct {
		name     string
		retry    wiredin.RetryPolicy
		method   string
		noBody   bool
		oneShot  bool
		wantSent bool
	}{
		{name: "unanswered", retry: wiredin.RetryPolicy{H1Stale: unanswered},
			method: http.MethodPost, wantSent: true},
		{name: "unanswered one-shot", retry: wiredin.RetryPolicy{H1Stale: unanswered},
			method: http.MethodPost, oneShot: true},
		{name: "none", method: http.MethodGet},
		{name: "only HTTP/2's", retry: wiredin.RetryPolicy{H2Stale: unanswered},
			method: http.MethodGet},
		{name: "safe GET",
			retry:  wiredin.RetryPolicy{H1Stale: wiredin.Resend{Mode: wiredin.RetrySafe}},
			method: http.MethodGet, wantSent: true},
		{name: "safe POST",
			retry:  wiredin.RetryPolicy{H1Stale: wiredin.Resend{Mode: wiredin.RetrySafe}},
			method: http.MethodPost},
		{name: "no body, without one",
			retry:  wiredin.RetryPolicy{H1Stale: wiredin.Resend{Mode: wiredin.RetryNoBody}},
			method: http.MethodDelete, noBody: true, wantSent: true},
		{name: "no body, with one",
			retry:  wiredin.RetryPolicy{H1Stale: wiredin.Resend{Mode: wiredin.RetryNoBody}},
			method: http.MethodGet},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			// Each connection answers its first request and drops its second unanswered.
			u, conns := h1Server(t, func(_, req int) string {
				if req > 0 {
					return ""
				}
				return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
			})
			c := newClient(t, preset(t, "okhttp-jvm-25", func(h *wiredin.HTTPStack) {
				h.Conn.Retry = tt.retry
			}))
			do(t, c, get(t, u))

			body := []byte("data")
			if tt.noBody {
				body = nil
			}
			req, err := NewRequest(tt.method, u, nil, body)
			if err != nil {
				t.Fatal(err)
			}
			once := &oneShot{}
			if tt.oneShot {
				req.Body = once.open
			}
			resp, err := c.Do(timeoutCtx(t), req)
			if tt.wantSent {
				if err != nil {
					t.Fatalf("Do: %v, want a resend on a new connection", err)
				}
				resp.Body.Close()
				if n := conns.Load(); n != 2 {
					t.Errorf("server saw %d connections, want 2", n)
				}
				return
			}
			var re *RequestError
			if !errors.As(err, &re) || !re.Reused || !errors.Is(err, ErrConnClosed) {
				t.Fatalf("Do error = %v, want a RequestError on a reused connection wrapping "+
					"ErrConnClosed", err)
			}
			if n := conns.Load(); n != 1 {
				t.Errorf("server saw %d connections, want no resend", n)
			}
			if tt.oneShot && once.opens.Load() != 2 {
				t.Errorf("body opened %d times, want a second try", once.opens.Load())
			}
		})
	}
}

// TestPresetStaleResendPerProtocol checks .NET's split: its HTTP/1 resends a bodiless
// request after a reused connection closed, its HTTP/2 resends nothing, and OkHttp's
// HTTP/2 does.
func TestPresetStaleResendPerProtocol(t *testing.T) {
	t.Run("HTTP/1", func(t *testing.T) {
		tests := []struct {
			name     string
			body     []byte
			wantSent bool
		}{
			{name: "GET", wantSent: true},
			{name: "POST with a body", body: []byte("data")},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				leakCheck(t)
				u, conns := h1Server(t, func(_, req int) string {
					if req > 0 {
						return ""
					}
					return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
				})
				c := newClient(t, preset(t, "dotnet-10", nil))
				do(t, c, get(t, u))
				method := http.MethodGet
				if tt.body != nil {
					method = http.MethodPost
				}
				req, err := NewRequest(method, u, nil, tt.body)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := c.Do(timeoutCtx(t), req)
				if resp != nil {
					resp.Body.Close()
				}
				if got := err == nil; got != tt.wantSent {
					t.Errorf("Do error = %v, want a resend: %v", err, tt.wantSent)
				}
				if want := 1 + btoi(tt.wantSent); conns.Load() != int32(want) {
					t.Errorf("server saw %d connections, want %d", conns.Load(), want)
				}
			})
		}
	})
	t.Run("HTTP/2", func(t *testing.T) {
		tests := []struct {
			preset   string
			wantSent bool
		}{
			{preset: "dotnet-10"},
			{preset: "okhttp-jvm-25", wantSent: true},
		}
		for _, tt := range tests {
			t.Run(tt.preset, func(t *testing.T) {
				leakCheck(t)
				var streams atomic.Int32
				u, trust, conns := h2Server(t, func(s h2Stream) {
					if streams.Add(1) == 2 {
						s.drop()
						return
					}
					s.respond("ok")
				})
				c := newClient(t, preset(t, tt.preset, nil), trust)
				do(t, c, get(t, u))
				resp, err := c.Do(timeoutCtx(t), get(t, u))
				if resp != nil {
					resp.Body.Close()
				}
				if got := err == nil; got != tt.wantSent {
					t.Errorf("Do error = %v, want a resend: %v", err, tt.wantSent)
				}
				if want := 1 + btoi(tt.wantSent); conns.Load() != int32(want) {
					t.Errorf("server saw %d connections, want %d", conns.Load(), want)
				}
			})
		}
	})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestValidation(t *testing.T) {
	leakCheck(t)
	base, accepted := h1Server(t, func(int, int) string {
		return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	})
	ok := func(*Request) {}
	tests := []struct {
		name    string
		preset  string
		edit    func(*Request)
		wantErr string
	}{
		{name: "method", edit: func(r *Request) { r.Method = "GE T" }, wantErr: "method"},
		{name: "empty method", edit: func(r *Request) { r.Method = "" }, wantErr: "method"},
		{name: "header name space", edit: setHeader("Bad Name", "v"), wantErr: "header name"},
		{name: "pseudo-header", edit: setHeader(":path", "/"), wantErr: "header name"},
		{name: "CRLF in value", edit: setHeader("X", "a\r\nY: b"), wantErr: "CR, LF or NUL"},
		{name: "NUL in value", edit: setHeader("X", "a\x00"), wantErr: "CR, LF or NUL"},
		{name: "no URL", edit: func(r *Request) { r.URL = nil }, wantErr: "no URL"},
		{name: "scheme", edit: func(r *Request) { r.URL.Scheme = "ftp" }, wantErr: "scheme"},
		{name: "no host", edit: func(r *Request) { r.URL.Host = "" }, wantErr: "no host"},
		{name: "relative path", edit: func(r *Request) { r.URL.Path = "x" },
			wantErr: "does not start with /"},
		{name: "space in query", edit: func(r *Request) { r.URL.RawQuery = "a b" },
			wantErr: "control character or space"},
		{name: "length below -1", edit: withBody(-2), wantErr: "below -1"},
		{name: "length without body", edit: func(r *Request) { r.ContentLength = 3 },
			wantErr: "no Body"},
		{name: "Content-Length disagrees",
			edit:    both(withBody(3), setHeader("Content-Length", "4")),
			wantErr: "Content-Length"},
		{name: "Content-Length with unknown length",
			edit: both(withBody(-1), setHeader("Content-Length", "3")), wantErr: "Content-Length"},
		{name: "Transfer-Encoding with a length",
			edit:    both(withBody(3), setHeader("Transfer-Encoding", "chunked")),
			wantErr: "Transfer-Encoding"},
		{name: "Transfer-Encoding gzip",
			edit:    both(withBody(-1), setHeader("Transfer-Encoding", "gzip")),
			wantErr: "Transfer-Encoding"},
		{name: "HTTP/1.0 unknown length", preset: "openssl-3.5", edit: withBody(-1),
			wantErr: "HTTP/1.0"},
		{name: "proxy scheme", edit: func(r *Request) { r.Proxy = mustURL(t, "ftp://p.test") },
			wantErr: "proxy scheme"},
		{name: "pinned with proxy", edit: func(r *Request) {
			r.Proxy = mustURL(t, "http://p.test")
			r.Addrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}, wantErr: "Addrs"},
		{name: "valid", edit: ok},
		{name: "agreeing Content-Length",
			edit: both(withBody(3), setHeader("Content-Length", "3"))},
		{name: "chunked unknown length",
			edit: both(withBody(-1), setHeader("Transfer-Encoding", "chunked"))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := tt.preset
			if name == "" {
				name = "okhttp-jvm-25"
			}
			c := newClient(t, preset(t, name, nil))
			req := get(t, base+"/")
			tt.edit(req)
			before := accepted.Load()

			resp, err := c.Do(timeoutCtx(t), req)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Do: %v", err)
				}
				resp.Body.Close()
				return
			}
			var re *RequestError
			if !errors.As(err, &re) || re.Phase != 0 ||
				!strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Do error = %v, want a phase-0 RequestError about %q", err, tt.wantErr)
			}
			if accepted.Load() != before {
				t.Error("Do connected for an invalid request")
			}
		})
	}
}

func setHeader(name, value string) func(*Request) {
	return func(r *Request) { r.Header = append(r.Header, Field{Name: name, Value: value}) }
}

func withBody(n int64) func(*Request) {
	return func(r *Request) {
		r.Method = http.MethodPost
		r.Body = BytesBody([]byte("abc"))
		r.ContentLength = n
	}
}

func both(fs ...func(*Request)) func(*Request) {
	return func(r *Request) {
		for _, f := range fs {
			f(r)
		}
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRequestErrorPhases(t *testing.T) {
	leakCheck(t)
	dead := listen(t)
	deadURL := "http://" + dead.Addr().String()
	dead.Close()

	proxy := listen(t)
	serveConns(t, proxy, func(_ int, conn net.Conn) {
		_, _ = conn.Read(make([]byte, 1024))
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\n\r\n")
	})
	untrusted := startServer(t, "h1", nil, echo)
	garbled, _ := h1Server(t, func(int, int) string { return "garbage\r\n\r\n" })

	tests := []struct {
		name      string
		url       string
		opts      []Option
		wantPhase Phase
		wantErr   func(error) bool
	}{
		{
			name: "dial", url: deadURL, wantPhase: PhaseDial,
			wantErr: func(err error) bool { _, ok := errors.AsType[*net.OpError](err); return ok },
		},
		{
			name: "proxy", url: "https://example.test/",
			opts:      []Option{WithProxy(mustURL(t, "http://"+proxy.Addr().String()))},
			wantPhase: PhaseProxy,
			wantErr: func(err error) bool {
				pe, ok := errors.AsType[*ProxyError](err)
				return ok && pe.StatusCode == http.StatusForbidden
			},
		},
		{
			name: "tls", url: untrusted.URL, wantPhase: PhaseTLS,
			wantErr: func(err error) bool {
				_, ok := errors.AsType[x509.UnknownAuthorityError](err)
				return ok
			},
		},
		{
			name: "read", url: garbled, wantPhase: PhaseRead,
			wantErr: func(err error) bool { return strings.Contains(err.Error(), "garbage") },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newClient(t, preset(t, "dotnet-10", nil), tt.opts...)
			_, err := c.Do(timeoutCtx(t), get(t, tt.url))
			var re *RequestError
			if !errors.As(err, &re) || re.Phase != tt.wantPhase || !tt.wantErr(err) {
				t.Errorf("Do error = %v (%#v), want phase %v and its cause", err, re, tt.wantPhase)
			}
		})
	}
}

func TestBodyReadError(t *testing.T) {
	leakCheck(t)
	ln := listen(t)
	serveConns(t, ln, func(_ int, conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
	})
	u := "http://" + ln.Addr().String()
	c := newClient(t, preset(t, "dotnet-10", nil))

	resp, err := c.Do(timeoutCtx(t), get(t, u))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	var re *RequestError
	if !errors.As(err, &re) || re.Phase != PhaseRead || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("read error = %v, want a PhaseRead RequestError wrapping "+
			"io.ErrUnexpectedEOF", err)
	}
}

func TestCloseIdle(t *testing.T) {
	for _, mode := range []string{"h1", "h2"} {
		t.Run(mode, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, mode, nil, echo)
			c := newClient(t, preset(t, "dotnet-10", nil), s.trust())

			do(t, c, get(t, s.URL))
			c.CloseIdle()
			eventually(t, "the idle connection to close", func() bool {
				return s.closed.Load() == 1
			})
			do(t, c, get(t, s.URL))
			if n := s.opened.Load(); n != 2 {
				t.Errorf("server saw %d connections, want a new one after CloseIdle", n)
			}
		})
	}
}

func TestClose(t *testing.T) {
	leakCheck(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	s := startServer(t, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/block" {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		echo(w, r)
	})
	defer close(release)
	c := newClient(t, preset(t, "dotnet-10", nil), s.trust())
	do(t, c, get(t, s.URL))

	errc := make(chan error, 1)
	go func() {
		_, err := c.Do(timeoutCtx(t), get(t, s.URL+"/block"))
		errc <- err
	}()
	<-entered
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-errc; !errors.Is(err, ErrConnClosed) {
		t.Errorf("in-flight Do error = %v, want ErrConnClosed", err)
	}
	if err := c.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	_, err := c.Do(context.Background(), get(t, s.URL))
	var re *RequestError
	if !errors.As(err, &re) || !errors.Is(err, ErrClosed) {
		t.Errorf("Do after Close = %v, want a RequestError wrapping ErrClosed", err)
	}
}

func TestNewRejects(t *testing.T) {
	tests := []struct {
		name string
		give func(t *testing.T) wiredin.Profile
		opts []Option
		want string
	}{
		{
			name: "h2 hello without an h2 stack",
			give: func(t *testing.T) wiredin.Profile {
				return preset(t, "android-16", func(h *wiredin.HTTPStack) { h.H2 = nil })
			},
			want: "no HTTP/2 stack",
		},
		{
			name: "invalid stack",
			give: func(t *testing.T) wiredin.Profile {
				return preset(t, "dotnet-10", func(h *wiredin.HTTPStack) {
					h.Conn.IdleTimeout = -1
				})
			},
			want: "idle timeout",
		},
		{
			name: "proxy scheme",
			give: func(t *testing.T) wiredin.Profile { return preset(t, "dotnet-10", nil) },
			opts: []Option{WithProxy(&url.URL{Scheme: "ftp", Host: "p.test"})},
			want: "proxy scheme",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.give(t), tt.opts...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("New error = %v, want one about %q", err, tt.want)
			}
		})
	}
}

func TestSessionResumption(t *testing.T) {
	never := func(p *wiredin.Profile) { p.Stack.Resumption = wiredin.ResumeNever }
	tests := []struct {
		name      string
		edit      func(*wiredin.Profile)
		newClient bool
		want      bool
	}{
		{name: "same client resumes", want: true},
		{name: "ResumeNever", edit: never},
		{name: "another client has its own cache", newClient: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, "h1", nil, echo)
			p := preset(t, "dotnet-10", nil)
			if tt.edit != nil {
				tt.edit(&p)
			}
			c := newClient(t, p, s.trust())

			do(t, c, get(t, s.URL))
			c.CloseIdle()
			if tt.newClient {
				c = newClient(t, p, s.trust())
			}
			resp, _ := do(t, c, get(t, s.URL))
			if resp.TLS.DidResume != tt.want {
				t.Errorf("DidResume = %v, want %v", resp.TLS.DidResume, tt.want)
			}
		})
	}
}

func TestPinnedAddrs(t *testing.T) {
	leakCheck(t)
	s := startServer(t, "", nil, echo)
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, preset(t, "okhttp-jvm-25", nil))
	req := get(t, "http://pinned.invalid:"+port+"/")
	req.Addrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

	if resp, _ := do(t, c, req); resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 from the pinned address", resp.StatusCode)
	}
}

// TestRefusedOnReusedConn refuses OkHttp 5's second request as the lab's port 8485 does: it
// goes out again, on the connection that refused it once and on a new one after that, where
// the refusal is final.
func TestRefusedOnReusedConn(t *testing.T) {
	leakCheck(t)
	var streams atomic.Int32
	u, trust, conns := h2Server(t, func(s h2Stream) {
		if streams.Add(1) > 1 {
			_ = s.fr.WriteRSTStream(s.id, http2ErrCode(ErrCodeRefusedStream))
			return
		}
		s.respond("ok")
	})
	c := newClient(t, preset(t, "android-16", nil), trust)

	do(t, c, get(t, u))
	err := try(t, c, get(t, u))
	if se, ok := errors.AsType[*StreamError](err); !ok || se.Code != ErrCodeRefusedStream {
		t.Errorf("Do error = %v, want a REFUSED_STREAM error", err)
	}
	if n := streams.Load(); n != 4 {
		t.Errorf("server saw %d streams, want 4", n)
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("server saw %d connections, want 2", n)
	}
}
