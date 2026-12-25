package httpc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/0xConstant1/wiredin"
)

func httpClient(c *Client) *http.Client { return &http.Client{Transport: c.RoundTripper()} }

func newHTTPRequest(
	t *testing.T, ctx context.Context, method, url string, body io.Reader,
) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// readAll reads and closes the response body.
func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// closeCount is a request body that counts its Close calls.
type closeCount struct {
	io.Reader
	closes atomic.Int32
}

func (b *closeCount) Close() error {
	b.closes.Add(1)
	return nil
}

func TestRoundTripperResponse(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Method", r.Method)
		switch r.URL.Path {
		case "/fixed":
			w.Header().Set("Content-Length", "11")
			_, _ = io.WriteString(w, "hello world")
		case "/stream":
			_, _ = io.WriteString(w, "ab")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "cd")
		default:
			_, _ = io.Copy(w, r.Body)
		}
	}
	tests := []struct {
		name       string
		preset     string
		tlsMode    string
		wantProto  string
		wantMajor  int
		wantMinor  int
		wantChunks bool // a streamed body arrives chunked
	}{
		{name: "h1 dotnet", preset: "dotnet-10", tlsMode: "h1", wantProto: "HTTP/1.1",
			wantMajor: 1, wantMinor: 1, wantChunks: true},
		{name: "h1 okhttp", preset: "okhttp-jvm-25", tlsMode: "h1", wantProto: "HTTP/1.1",
			wantMajor: 1, wantMinor: 1, wantChunks: true},
		{name: "h2 dotnet", preset: "dotnet-10", tlsMode: "h2", wantProto: "HTTP/2.0",
			wantMajor: 2},
		{name: "h2 okhttp", preset: "okhttp-jvm-25", tlsMode: "h2", wantProto: "HTTP/2.0",
			wantMajor: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, tt.tlsMode, nil, handler)
			hc := httpClient(newClient(t, preset(t, tt.preset, nil), s.trust()))
			ctx := timeoutCtx(t)

			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodHead} {
				req := newHTTPRequest(t, ctx, method, s.URL+"/fixed", nil)
				if method == http.MethodPost {
					req = newHTTPRequest(t, ctx, method, s.URL+"/echo", strings.NewReader("payload"))
				}
				resp, err := hc.Do(req)
				if err != nil {
					t.Fatalf("%s: %v", method, err)
				}
				got := readAll(t, resp)
				want := map[string]string{
					http.MethodGet: "hello world", http.MethodPost: "payload", http.MethodHead: "",
				}[method]
				if got != want {
					t.Errorf("%s: body %q, want %q", method, got, want)
				}
				if resp.StatusCode != http.StatusOK || resp.Status != "200 OK" {
					t.Errorf("%s: status %d %q, want 200 \"200 OK\"", method, resp.StatusCode,
						resp.Status)
				}
				if resp.Proto != tt.wantProto || resp.ProtoMajor != tt.wantMajor ||
					resp.ProtoMinor != tt.wantMinor {
					t.Errorf("%s: proto %s %d.%d, want %s", method, resp.Proto, resp.ProtoMajor,
						resp.ProtoMinor, tt.wantProto)
				}
				if v := resp.Header["X-Method"]; len(v) != 1 || v[0] != method {
					t.Errorf("%s: Header[X-Method] = %q, want the canonical key", method, v)
				}
				if method != http.MethodPost && resp.ContentLength != 11 {
					t.Errorf("%s: ContentLength = %d, want 11", method, resp.ContentLength)
				}
				if resp.TLS == nil || resp.Request != req || resp.Uncompressed {
					t.Errorf("%s: TLS %v, Request %p (want %p), Uncompressed %v", method,
						resp.TLS, resp.Request, req, resp.Uncompressed)
				}
			}

			resp, err := hc.Get(s.URL + "/stream")
			if err != nil {
				t.Fatal(err)
			}
			if got := readAll(t, resp); got != "abcd" {
				t.Errorf("streamed body = %q, want abcd", got)
			}
			if resp.ContentLength != -1 {
				t.Errorf("streamed ContentLength = %d, want -1", resp.ContentLength)
			}
			wantTE := []string(nil)
			if tt.wantChunks {
				wantTE = []string{"chunked"}
			}
			if !slices.Equal(resp.TransferEncoding, wantTE) || resp.Header.Get("Transfer-Encoding") != "" {
				t.Errorf("TransferEncoding = %q, header %q, want %q and none in Header",
					resp.TransferEncoding, resp.Header.Get("Transfer-Encoding"), wantTE)
			}
		})
	}
}

func TestRoundTripperRedirectReplaysBody(t *testing.T) {
	tests := []struct {
		name     string
		tlsMode  string
		code     int
		oneShot  bool
		wantCode int
	}{
		{name: "h1 307", tlsMode: "h1", code: http.StatusTemporaryRedirect,
			wantCode: http.StatusOK},
		{name: "h1 308", tlsMode: "h1", code: http.StatusPermanentRedirect,
			wantCode: http.StatusOK},
		{name: "h2 307", tlsMode: "h2", code: http.StatusTemporaryRedirect,
			wantCode: http.StatusOK},
		{name: "h2 308", tlsMode: "h2", code: http.StatusPermanentRedirect,
			wantCode: http.StatusOK},
		// Without GetBody http.Client hands back the redirect instead of following it.
		{name: "h1 307 one-shot", tlsMode: "h1", code: http.StatusTemporaryRedirect,
			oneShot: true, wantCode: http.StatusTemporaryRedirect},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var ends atomic.Int32
			s := startServer(t, tt.tlsMode, nil, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					_, _ = io.Copy(io.Discard, r.Body)
					http.Redirect(w, r, "/end", tt.code)
					return
				}
				ends.Add(1)
				echo(w, r)
			})
			hc := httpClient(newClient(t, preset(t, "dotnet-10", nil), s.trust()))

			var body io.Reader = strings.NewReader("payload")
			if tt.oneShot {
				body = io.MultiReader(body)
			}
			req := newHTTPRequest(t, timeoutCtx(t), http.MethodPost, s.URL+"/start", body)
			req.ContentLength = int64(len("payload"))
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got := readAll(t, resp)
			if resp.StatusCode != tt.wantCode {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantCode)
			}
			wantEnds := int32(1)
			if tt.oneShot {
				wantEnds = 0
			} else if got != "payload" || resp.Header.Get("X-Method") != http.MethodPost {
				t.Errorf("redirected to %s %q, want POST \"payload\"",
					resp.Header.Get("X-Method"), got)
			}
			if n := ends.Load(); n != wantEnds {
				t.Errorf("server saw %d redirected requests, want %d", n, wantEnds)
			}
		})
	}
}

// headServer answers plain HTTP/1.1 requests with "ok" and sends each request head it
// read on the returned channel. It counts connections.
func headServer(t *testing.T) (string, <-chan string, *atomic.Int32) {
	t.Helper()
	ln := listen(t)
	heads := make(chan string, 16)
	var conns atomic.Int32
	serveConns(t, ln, func(_ int, conn net.Conn) {
		conns.Add(1)
		var rec bytes.Buffer
		br := bufio.NewReader(io.TeeReader(conn, &rec))
		for {
			rec.Reset()
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			head, _, _ := bytes.Cut(rec.Bytes(), []byte("\r\n\r\n"))
			_, _ = io.Copy(io.Discard, req.Body)
			heads <- string(head)
			if _, err := io.WriteString(conn,
				"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
				return
			}
		}
	})
	return "http://" + ln.Addr().String(), heads, &conns
}

// headNames returns the field names of a raw HTTP/1 head, after its request line.
func headNames(head string) []string {
	var names []string
	for _, line := range strings.Split(head, "\r\n")[1:] {
		name, _, _ := strings.Cut(line, ":")
		names = append(names, name)
	}
	return names
}

func fieldNames(fields []Field) []string {
	var names []string
	for _, f := range fields {
		names = append(names, f.Name)
	}
	return names
}

// orderHeader is the same caller header for every order test; a map has no order.
func orderHeader() http.Header {
	return http.Header{
		"X-Zeta":       {"z"},
		"Accept":       {"*/*"},
		"User-Agent":   {"Radarr/6.0"},
		"Content-Type": {"text/plain"},
		"X-Alpha":      {"a1", "a2"},
	}
}

func TestRoundTripperHeaderOrderH1(t *testing.T) {
	tests := []struct {
		preset string
		want   []string
		alpha  string
	}{
		{
			// Host pinned first, the caller's slot, then the library's fields. .NET joins
			// the values of a header.
			preset: "dotnet-10",
			want: []string{"Host", "Accept", "User-Agent", "X-Alpha", "X-Zeta",
				"Accept-Encoding", "Content-Type", "Content-Length"},
			alpha: "X-Alpha: a1, a2\r\n",
		},
		{
			// User-Agent is a template name, so it leads the caller's slot; the template
			// adds none of its own once the caller sent one.
			preset: "okhttp-jvm-25",
			want: []string{"User-Agent", "Accept", "X-Alpha", "X-Alpha", "X-Zeta",
				"Content-Type", "Content-Length", "Host", "Connection", "Accept-Encoding"},
			alpha: "X-Alpha: a1\r\nX-Alpha: a2\r\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			u, heads, _ := headServer(t)
			hc := httpClient(newClient(t, preset(t, tt.preset, nil)))

			req := newHTTPRequest(t, timeoutCtx(t), http.MethodPost, u, strings.NewReader("hello"))
			req.Header = orderHeader()
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readAll(t, resp)
			head := <-heads
			if got := headNames(head); !slices.Equal(got, tt.want) {
				t.Errorf("wire order %q, want %q\n%s", got, tt.want, head)
			}
			if !strings.Contains(head, tt.alpha) {
				t.Errorf("X-Alpha's values out of order:\n%s", head)
			}
		})
	}
}

func TestRoundTripperHeaderOrderH2(t *testing.T) {
	tests := []struct {
		preset string
		want   []string
	}{
		{
			preset: "dotnet-10",
			want: []string{":method", ":scheme", ":authority", ":path", "accept",
				"user-agent", "x-alpha", "x-zeta", "accept-encoding", "content-type"},
		},
		{
			preset: "okhttp-jvm-25",
			want: []string{":method", ":path", ":authority", ":scheme", "user-agent",
				"accept", "x-alpha", "x-alpha", "x-zeta", "content-type", "accept-encoding"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			got := make(chan []string, 1)
			u, trust, _ := h2Server(t, func(s h2Stream) {
				var names []string
				for _, f := range s.fields {
					names = append(names, f.Name)
				}
				got <- names
				s.respond("ok")
			})
			hc := httpClient(newClient(t, preset(t, tt.preset, nil), trust))

			req := newHTTPRequest(t, timeoutCtx(t), http.MethodGet, u, nil)
			req.Header = orderHeader()
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readAll(t, resp)
			if names := <-got; !slices.Equal(names, tt.want) {
				t.Errorf("field order %q, want %q", names, tt.want)
			}
		})
	}
}

// TestRoundTripperOrderMatchesDo checks that the RoundTripper sends what Do sends for the
// same fields in the order RoundTripper documents.
func TestRoundTripperOrderMatchesDo(t *testing.T) {
	for _, name := range []string{"dotnet-10", "okhttp-jvm-25", "python-urllib-3.14"} {
		t.Run(name, func(t *testing.T) {
			leakCheck(t)
			u, heads, _ := headServer(t)
			c := newClient(t, preset(t, name, nil))

			req := newHTTPRequest(t, timeoutCtx(t), http.MethodPost, u, strings.NewReader("hello"))
			req.Header = orderHeader()
			resp, err := httpClient(c).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readAll(t, resp)
			viaRoundTripper := <-heads

			fields := c.RoundTripper().(*roundTripper).fields(req)
			do(t, c, &Request{Method: http.MethodPost, URL: req.URL, Header: fields,
				Body: BytesBody([]byte("hello")), ContentLength: 5})
			if viaDo := <-heads; viaDo != viaRoundTripper {
				t.Errorf("RoundTripper sent\n%s\nDo sent\n%s", viaRoundTripper, viaDo)
			}
		})
	}
}

func TestRoundTripperHost(t *testing.T) {
	t.Run("h1", func(t *testing.T) {
		leakCheck(t)
		u, heads, _ := headServer(t)
		hc := httpClient(newClient(t, preset(t, "dotnet-10", nil)))

		req := newHTTPRequest(t, timeoutCtx(t), http.MethodGet, u, nil)
		req.Host = "virtual.test"
		req.Header.Set("Host", "ignored.test")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp)
		head := <-heads
		if !strings.HasPrefix(head, "GET / HTTP/1.1\r\nHost: virtual.test\r\n") ||
			strings.Count(head, "Host:") != 1 {
			t.Errorf("head does not lead with the one Host virtual.test:\n%s", head)
		}
	})

	t.Run("h2", func(t *testing.T) {
		leakCheck(t)
		got := make(chan string, 4)
		u, trust, _ := h2Server(t, func(s h2Stream) {
			for _, f := range s.fields {
				if f.Name == ":authority" || f.Name == "host" {
					got <- f.Name + "=" + f.Value
				}
			}
			s.respond("ok")
		})
		hc := httpClient(newClient(t, preset(t, "dotnet-10", nil), trust))

		req := newHTTPRequest(t, timeoutCtx(t), http.MethodGet, u, nil)
		req.Host = "virtual.test"
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp)
		if a := <-got; a != ":authority=virtual.test" || len(got) != 0 {
			t.Errorf("got %s, want only :authority=virtual.test", a)
		}
	})
}

func TestRoundTripperCloseAndIdle(t *testing.T) {
	leakCheck(t)
	u, heads, conns := headServer(t)
	hc := httpClient(newClient(t, preset(t, "okhttp-jvm-25", nil)))

	for range 2 {
		req := newHTTPRequest(t, timeoutCtx(t), "", u, nil)
		req.Close = true
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp)
		head := <-heads
		if !strings.HasPrefix(head, "GET ") || !strings.Contains(head, "\r\nConnection: close") ||
			strings.Contains(head, "Keep-Alive") {
			t.Errorf("head is not a GET with Connection: close alone:\n%s", head)
		}
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("server saw %d connections, want one per Close request", n)
	}

	s := startServer(t, "", nil, echo)
	resp, err := hc.Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	hc.CloseIdleConnections()
	eventually(t, "CloseIdleConnections to close the idle connection", func() bool {
		return s.closed.Load() == 1
	})
}

func TestRoundTripperOneShotBodyNotResent(t *testing.T) {
	tests := []struct {
		name     string
		oneShot  bool
		wantConn int32
	}{
		{name: "GetBody resends on a new connection", wantConn: 2},
		{name: "one-shot body fails", oneShot: true, wantConn: 1},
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
			p := preset(t, "okhttp-jvm-25", nil)
			if m := p.HTTP.Conn.Retry.H1Stale.Mode; m != wiredin.RetryUnanswered {
				t.Fatalf("okhttp-jvm-25 H1Stale mode = %v, want RetryUnanswered", m)
			}
			hc := httpClient(newClient(t, p))
			resp, err := hc.Get(u)
			if err != nil {
				t.Fatal(err)
			}
			readAll(t, resp)

			body := &closeCount{Reader: strings.NewReader("data")}
			req := newHTTPRequest(t, timeoutCtx(t), http.MethodPost, u, body)
			req.ContentLength = 4
			if !tt.oneShot {
				req.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("data")), nil
				}
			}
			resp, err = hc.Do(req)
			if body.closes.Load() == 0 {
				t.Error("the request body was not closed")
			}
			if n := conns.Load(); n != tt.wantConn {
				t.Errorf("server saw %d connections, want %d", n, tt.wantConn)
			}
			if !tt.oneShot {
				if err != nil {
					t.Fatalf("Do: %v, want a resend from GetBody", err)
				}
				readAll(t, resp)
				return
			}
			var re *RequestError
			if !errors.As(err, &re) || !re.Reused || !errors.Is(err, ErrConnClosed) {
				t.Errorf("Do error = %v, want the first attempt's RequestError, reused and "+
					"wrapping ErrConnClosed", err)
			}
		})
	}
}

func TestRoundTripperContextCancel(t *testing.T) {
	for _, mode := range []string{"h1", "h2"} {
		t.Run(mode, func(t *testing.T) {
			leakCheck(t)
			entered := make(chan struct{})
			s := startServer(t, mode, nil, func(w http.ResponseWriter, r *http.Request) {
				// net/http's HTTP/1 server notices the client's close only once the body is read.
				_, _ = io.Copy(io.Discard, r.Body)
				close(entered)
				<-r.Context().Done()
			})
			hc := httpClient(newClient(t, preset(t, "dotnet-10", nil), s.trust()))

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body := &closeCount{Reader: strings.NewReader("data")}
			req := newHTTPRequest(t, ctx, http.MethodPost, s.URL, body)
			req.ContentLength = 4
			go func() {
				<-entered
				cancel()
			}()
			_, err := hc.Do(req)
			var (
				ue *url.Error
				re *RequestError
			)
			if !errors.As(err, &ue) || !errors.As(err, &re) || !errors.Is(err, context.Canceled) {
				t.Errorf("Do error = %v, want a url.Error around a RequestError wrapping "+
					"context.Canceled", err)
			}
			if body.closes.Load() == 0 {
				t.Error("the request body was not closed")
			}
		})
	}
}

func TestRoundTripperTrailers(t *testing.T) {
	for _, mode := range []string{"h1", "h2"} {
		t.Run(mode, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, mode, nil, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Trailer", "X-Sum")
				_, _ = io.WriteString(w, "body")
				w.(http.Flusher).Flush()
				w.Header().Set("X-Sum", "42")
				w.Header().Set(http.TrailerPrefix+"X-Late", "late")
			})
			hc := httpClient(newClient(t, preset(t, "dotnet-10", nil), s.trust()))

			resp, err := hc.Get(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			if v, ok := resp.Trailer["X-Sum"]; !ok || v != nil {
				t.Errorf("Trailer before EOF = %v, want the declared X-Sum without a value",
					resp.Trailer)
			}
			if got := readAll(t, resp); got != "body" {
				t.Errorf("body = %q, want body", got)
			}
			if resp.Trailer.Get("X-Sum") != "42" || resp.Trailer.Get("X-Late") != "late" {
				t.Errorf("Trailer after EOF = %v, want X-Sum 42 and X-Late late", resp.Trailer)
			}
		})
	}
}

func TestRoundTripperErrorUnwraps(t *testing.T) {
	leakCheck(t)
	s := startServer(t, "h1", nil, echo)
	hc := httpClient(newClient(t, preset(t, "dotnet-10", nil)))

	resp, err := hc.Get(s.URL)
	if resp != nil {
		resp.Body.Close()
	}
	var (
		ue *url.Error
		re *RequestError
	)
	if !errors.As(err, &ue) || !errors.As(err, &re) || re.Phase != PhaseTLS {
		t.Fatalf("Get error = %v, want a url.Error around a PhaseTLS RequestError", err)
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		t.Errorf("Get error = %v, want it to unwrap to x509.UnknownAuthorityError", err)
	}
}

func TestRoundTripperRejects(t *testing.T) {
	leakCheck(t)
	u, conns := h1Server(t, func(int, int) string {
		return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	})
	tests := []struct {
		name    string
		edit    func(*http.Request)
		wantErr string
	}{
		{name: "trailer", edit: func(r *http.Request) {
			r.Trailer = http.Header{"X-Sum": nil}
		}, wantErr: "trailers"},
		{name: "transfer encoding", edit: func(r *http.Request) {
			r.TransferEncoding = []string{"gzip", "chunked"}
		}, wantErr: "TransferEncoding"},
		{name: "length without body", edit: func(r *http.Request) {
			r.Body, r.GetBody = nil, nil
			r.ContentLength = 3
		}, wantErr: "no Body"},
		{name: "header name", edit: func(r *http.Request) {
			r.Header["Bad Name"] = []string{"v"}
		}, wantErr: "header name"},
		{name: "header value", edit: func(r *http.Request) {
			r.Header.Set("X", "a\r\nY: b")
		}, wantErr: "CR, LF or NUL"},
		{name: "host", edit: func(r *http.Request) { r.Host = "a b" }, wantErr: "Host"},
		{name: "scheme", edit: func(r *http.Request) { r.URL.Scheme = "ftp" },
			wantErr: "scheme"},
		{name: "no URL", edit: func(r *http.Request) { r.URL = nil }, wantErr: "no URL"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := newClient(t, preset(t, "okhttp-jvm-25", nil)).RoundTripper()
			body := &closeCount{Reader: strings.NewReader("abc")}
			req := newHTTPRequest(t, timeoutCtx(t), http.MethodPost, u, body)
			tt.edit(req)

			resp, err := rt.RoundTrip(req)
			var re *RequestError
			if resp != nil || !errors.As(err, &re) || re.Phase != 0 ||
				!strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("RoundTrip = %v, %v, want a phase-0 RequestError about %q",
					resp, err, tt.wantErr)
			}
			if body.closes.Load() != 1 && req.Body != nil {
				t.Errorf("body closed %d times, want once", body.closes.Load())
			}
			if conns.Load() != 0 {
				t.Error("RoundTrip connected for an invalid request")
			}
		})
	}
}

func TestOutgoingLength(t *testing.T) {
	body := io.NopCloser(strings.NewReader("abc"))
	tests := []struct {
		name string
		give http.Request
		want int64
	}{
		{name: "no body", give: http.Request{}, want: 0},
		{name: "NoBody", give: http.Request{Body: http.NoBody, ContentLength: 5}, want: 0},
		{name: "known", give: http.Request{Body: body, ContentLength: 3}, want: 3},
		{name: "zero with a body", give: http.Request{Body: body}, want: -1},
		{name: "unknown", give: http.Request{Body: body, ContentLength: -1}, want: -1},
		{name: "chunked", give: http.Request{Body: body, ContentLength: 3,
			TransferEncoding: []string{"chunked"}}, want: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := outgoingLength(&tt.give)
			if err != nil || got != tt.want {
				t.Errorf("outgoingLength = %d, %v, want %d", got, err, tt.want)
			}
		})
	}
}
