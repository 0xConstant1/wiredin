package httpc

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const _okH1 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

func newReq(t *testing.T, method, url string, body []byte) *Request {
	t.Helper()
	req, err := NewRequest(method, url, nil, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// try sends req and drops the response, for tests that count what the server saw.
func try(t *testing.T, c *Client, req *Request) error {
	t.Helper()
	resp, err := c.Do(timeoutCtx(t), req)
	if resp != nil {
		resp.Body.Close()
	}
	return err
}

// curlProfile is a profile that offers h2 with curl's HTTP stack, over .NET's OpenSSL.
func curlProfile(t *testing.T) wiredin.Profile {
	t.Helper()
	stack, ok := wiredin.HTTPStackByName("curl")
	if !ok {
		t.Fatal(`no HTTP stack "curl"`)
	}
	p := preset(t, "dotnet-10", func(h *wiredin.HTTPStack) { *h = stack })
	p.Stack.NoCloseNotify = false // curl calls SSL_shutdown
	return p
}

// push breaks the rule Firefox and curl close over: it promises a stream though the client
// disabled push.
func (s h2Stream) push() {
	var buf []byte
	enc := hpack.NewEncoder(sliceWriter{&buf})
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"}, {Name: ":path", Value: "/pushed"},
	} {
		_ = enc.WriteField(f)
	}
	_ = s.fr.WritePushPromise(http2.PushPromiseParam{
		StreamID: s.id, PromiseID: 2, BlockFragment: buf, EndHeaders: true,
	})
}

// TestMaxAttemptsHTTP1 sends one request over a connection that went stale and on over new
// ones that all close unanswered.
func TestMaxAttemptsHTTP1(t *testing.T) {
	unanswered := wiredin.Resend{Mode: wiredin.RetryUnanswered}
	perCause := wiredin.RetryPolicy{H1Stale: unanswered, H1New: unanswered}
	shared := perCause
	shared.MaxAttempts = 6
	tests := []struct {
		name     string
		edit     func(*wiredin.HTTPStack)
		attempts int32
	}{
		{name: "per cause", attempts: 3,
			edit: func(h *wiredin.HTTPStack) { h.Conn.Retry = perCause }},
		{name: "one budget for both causes", attempts: 6,
			edit: func(h *wiredin.HTTPStack) { h.Conn.Retry = shared }},
		{name: "dotnet-10", attempts: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var requests atomic.Int32
			u, _ := h1Server(t, func(int, int) string {
				if requests.Add(1) == 1 {
					return _okH1
				}
				return ""
			})
			c := newClient(t, preset(t, "dotnet-10", tt.edit))
			do(t, c, get(t, u))
			if err := try(t, c, get(t, u)); !errors.Is(err, ErrConnClosed) {
				t.Errorf("Do error = %v, want ErrConnClosed", err)
			}
			if n := requests.Load() - 1; n != tt.attempts {
				t.Errorf("server saw %d attempts, want %d", n, tt.attempts)
			}
		})
	}
}

// TestMaxAttemptsCountsRefusals mixes a refused stream with a dropped connection, which
// Firefox counts against the same ten attempts.
func TestMaxAttemptsCountsRefusals(t *testing.T) {
	leakCheck(t)
	var streams atomic.Int32
	u, trust, _ := h2Server(t, func(s h2Stream) {
		if streams.Add(1)%2 == 0 {
			s.drop()
			return
		}
		_ = s.fr.WriteRSTStream(s.id, http2ErrCode(ErrCodeRefusedStream))
	})
	c := newClient(t, preset(t, "firefox-161", nil), trust)
	if err := try(t, c, get(t, u)); err == nil {
		t.Error("Do = nil error from a server that never answers")
	}
	if n := streams.Load(); n != 10 {
		t.Errorf("server saw %d attempts, want 10", n)
	}
}

// TestFirefoxNewConnectionResend checks which requests Firefox restarts after a new
// HTTP/1.1 connection closed unanswered: those with a safe method.
func TestFirefoxNewConnectionResend(t *testing.T) {
	tests := []struct {
		method   string
		attempts int32
	}{
		{method: http.MethodGet, attempts: 10},
		{method: http.MethodOptions, attempts: 10},
		{method: http.MethodPut, attempts: 1},
		{method: http.MethodDelete, attempts: 1},
		{method: http.MethodPost, attempts: 1},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			leakCheck(t)
			u, conns := h1Server(t, func(int, int) string { return "" })
			c := newClient(t, preset(t, "firefox-161", nil))
			if err := try(t, c, newReq(t, tt.method, u, nil)); !errors.Is(err, ErrConnClosed) {
				t.Errorf("Do error = %v, want ErrConnClosed", err)
			}
			if n := conns.Load(); n != tt.attempts {
				t.Errorf("server saw %d connections, want %d", n, tt.attempts)
			}
		})
	}
}

// TestRetrySafeUnsent checks that RetrySafe resends any method whose request never went out.
func TestRetrySafeUnsent(t *testing.T) {
	put := newReq(t, http.MethodPut, "http://example.com/", []byte("data"))
	if allows(wiredin.RetrySafe, put, ErrConnClosed) {
		t.Error("allows() = true for a PUT that went out")
	}
	unsent := fmt.Errorf("%w: %w", ErrConnClosed, &wire.UnsentError{Err: net.ErrClosed})
	if !allows(wiredin.RetrySafe, put, unsent) {
		t.Error("allows() = false for a PUT that never went out")
	}
}

// TestDotNetStaleReset checks that .NET resends after a clean EOF alone: the server resets
// the reused connection instead.
func TestDotNetStaleReset(t *testing.T) {
	leakCheck(t)
	ln := listen(t)
	var conns atomic.Int32
	serveConns(t, ln, func(_ int, conn net.Conn) {
		conns.Add(1)
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, _okH1)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		// A close with the linger time at 0 sends a RST.
		_ = conn.(*net.TCPConn).SetLinger(0)
	})
	u := "http://" + ln.Addr().String()
	c := newClient(t, preset(t, "dotnet-10", nil))
	do(t, c, get(t, u))
	if err := try(t, c, get(t, u)); !errors.Is(err, ErrConnClosed) || errors.Is(err, io.EOF) {
		t.Errorf("Do error = %v, want ErrConnClosed from a reset", err)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("server saw %d connections, want no resend", n)
	}
}

func TestH2ResetResend(t *testing.T) {
	tests := []struct {
		name     string
		preset   string
		code     ErrCode
		attempts int32
	}{
		{name: "firefox", preset: "firefox-161", code: ErrCodeInternal, attempts: 2},
		{name: "firefox keeps a cancelled one", preset: "firefox-161", code: ErrCodeCancel,
			attempts: 1},
		{name: "dotnet", preset: "dotnet-10", code: ErrCodeInternal, attempts: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var streams atomic.Int32
			u, trust, _ := h2Server(t, func(s h2Stream) {
				if streams.Add(1) == 1 {
					_ = s.fr.WriteRSTStream(s.id, http2ErrCode(tt.code))
					return
				}
				s.respond("ok")
			})
			c := newClient(t, preset(t, tt.preset, nil), trust)
			err := try(t, c, get(t, u))
			if resent := tt.attempts > 1; (err == nil) != resent {
				t.Errorf("Do error = %v, want a resend: %v", err, resent)
			}
			if n := streams.Load(); n != tt.attempts {
				t.Errorf("server saw %d streams, want %d", n, tt.attempts)
			}
		})
	}
}

// TestConnErrorResend checks RetryPolicy.ConnError against a server that breaks a rule
// after each request: Firefox sends the request on up to nine new connections over a push,
// as it did on the lab's port 8475, and once over a malformed frame, as on 8474.
func TestConnErrorResend(t *testing.T) {
	push := func(s h2Stream) { s.push() }
	malformed := func(s h2Stream) {
		_ = s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5))
	}
	tests := []struct {
		name      string
		preset    string
		method    string
		fail      func(h2Stream)
		failures  int32 // connections that fail
		wantConns int32
		wantErr   bool
	}{
		{name: "firefox recovers", preset: "firefox-161", method: http.MethodGet, fail: push,
			failures: 2, wantConns: 3},
		{name: "firefox gives up after ten", preset: "firefox-161", method: http.MethodGet,
			fail: push, failures: 100, wantConns: 10, wantErr: true},
		{name: "firefox restarts a POST too", preset: "firefox-161", method: http.MethodPost,
			fail: push, failures: 1, wantConns: 2},
		{name: "firefox over a malformed frame", preset: "firefox-161", method: http.MethodGet,
			fail: malformed, failures: 100, wantConns: 1, wantErr: true},
		{name: "chrome", preset: "chrome-158", method: http.MethodGet, fail: malformed,
			failures: 100, wantConns: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			u, trust, conns := h2Server(t, func(s h2Stream) {
				if int32(s.conn) < tt.failures {
					tt.fail(s)
					return
				}
				s.respond("ok")
			})
			c := newClient(t, preset(t, tt.preset, nil), trust)
			err := try(t, c, newReq(t, tt.method, u, nil))
			_, connErr := errors.AsType[*ConnError](err)
			if connErr != tt.wantErr || (err != nil) != tt.wantErr {
				t.Errorf("Do error = %v, want a ConnError: %v", err, tt.wantErr)
			}
			if n := conns.Load(); n != tt.wantConns {
				t.Errorf("server saw %d connections, want %d", n, tt.wantConns)
			}
		})
	}
}

// TestCurlRefusedStream replays the lab's port 8479: curl sends a refused request six
// times, each on a connection of its own, and closes all but the last with a GOAWAY.
func TestCurlRefusedStream(t *testing.T) {
	leakCheck(t)
	cert, trust := selfSigned(t)
	ln := listen(t)
	var (
		mu    sync.Mutex
		ends  = make(map[int]string) // how each connection ended
		ended sync.WaitGroup
	)
	ended.Add(6)
	serveConns(t, ln, func(n int, raw net.Conn) {
		defer ended.Done()
		how := refuseStreams(raw, cert)
		mu.Lock()
		ends[n] = how
		mu.Unlock()
	})
	c := newClient(t, curlProfile(t), trust)
	err := try(t, c, get(t, "https://"+ln.Addr().String()))
	if se, ok := errors.AsType[*StreamError](err); !ok || se.Code != ErrCodeRefusedStream {
		t.Errorf("Do error = %v, want REFUSED_STREAM", err)
	}
	done := make(chan struct{})
	go func() { ended.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("not every connection closed")
	}
	mu.Lock()
	defer mu.Unlock()
	for n := range 6 {
		want := `GOAWAY NO_ERROR "shutdown\x00", close_notify`
		if n == 5 {
			want = "FIN"
		}
		if ends[n] != want {
			t.Errorf("connection %d ended with %s, want %s", n, ends[n], want)
		}
	}
}

// tapConn keeps every byte read from the client.
type tapConn struct {
	net.Conn
	read []byte
}

func (c *tapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read = append(c.read, p[:n]...)
	return n, err
}

// closeNotify reports whether the last TLS record read is an alert, which TLS 1.3 encrypts
// as 19 bytes: the alert's 2, its content type and the 16 of the AEAD tag.
func (c *tapConn) closeNotify() bool {
	last := 0
	for b := c.read; len(b) >= 5; {
		last = int(b[3])<<8 | int(b[4])
		b = b[min(len(b), 5+last):]
	}
	return last == 19
}

// refuseStreams serves HTTP/2 on raw, refuses every stream, and returns how the client
// ended the connection.
func refuseStreams(raw net.Conn, cert tls.Certificate) string {
	tap := &tapConn{Conn: raw}
	conn := tls.Server(tap, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS13,
	})
	defer conn.Close()
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return err.Error()
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		return err.Error()
	}
	how := ""
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			if tap.closeNotify() {
				return how + "close_notify"
			}
			return how + "FIN"
		}
		switch f := f.(type) {
		case *http2.HeadersFrame:
			_ = fr.WriteRSTStream(f.StreamID, http2.ErrCodeRefusedStream)
		case *http2.GoAwayFrame:
			how = fmt.Sprintf("GOAWAY %v %q, ", f.ErrCode, f.DebugData())
		}
	}
}
