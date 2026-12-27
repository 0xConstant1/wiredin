package httpc

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/molecule-man/go-brrr"

	"github.com/0xConstant1/wiredin"
)

// flushWriter is what every encoder in these tests offers.
type flushWriter interface {
	io.WriteCloser
	Flush() error
}

func newEncoder(t *testing.T, coding string, w io.Writer) flushWriter {
	t.Helper()
	var (
		enc flushWriter
		err error
	)
	switch coding {
	case "gzip", "x-gzip":
		enc = gzip.NewWriter(w)
	case "deflate":
		enc = zlib.NewWriter(w)
	case "raw deflate":
		enc, err = flate.NewWriter(w, flate.DefaultCompression)
	case "br":
		enc, err = brrr.NewWriter(w, 5)
	case "zstd":
		enc, err = zstd.NewWriter(w, zstd.WithEncoderConcurrency(1))
	default:
		t.Fatalf("no encoder for %q", coding)
	}
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func encode(t *testing.T, coding string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := newEncoder(t, coding, &buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func header(h []Field, name string) (string, bool) {
	i := slices.IndexFunc(h, func(f Field) bool { return strings.EqualFold(f.Name, name) })
	if i < 0 {
		return "", false
	}
	return h[i].Value, true
}

// sends answers every request with b under the given Content-Encoding values.
func sends(b []byte, codings ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Content-Encoding"] = codings
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Write(b)
	}
}

func TestDecompression(t *testing.T) {
	text := []byte(strings.Repeat("a body that compresses well, ", 20000))
	member := encode(t, "gzip", text)
	tests := []struct {
		name    string
		codings []string
		body    []byte
		want    []byte
	}{
		{name: "gzip", codings: []string{"gzip"}, body: member, want: text},
		{name: "x-gzip in capitals", codings: []string{"X-GZIP"}, body: member, want: text},
		{name: "gzip members", codings: []string{"gzip"}, body: slices.Concat(member, member),
			want: slices.Concat(text, text)},
		{name: "gzip before other octets", codings: []string{"gzip"},
			body: append(slices.Clone(member), "\n\x00\x00"...), want: text},
		{name: "deflate", codings: []string{"deflate"}, body: encode(t, "deflate", text), want: text},
		{name: "deflate without zlib's header", codings: []string{"deflate"},
			body: encode(t, "raw deflate", text), want: text},
		{name: "br", codings: []string{"br"}, body: encode(t, "br", text), want: text},
		{name: "zstd", codings: []string{"zstd"}, body: encode(t, "zstd", text), want: text},
		{name: "stacked in a list", codings: []string{"gzip, br"},
			body: encode(t, "br", member), want: text},
		{name: "stacked in two fields", codings: []string{"identity, gzip", "zstd"},
			body: encode(t, "zstd", member), want: text},
		{name: "empty", codings: []string{"br"}},
	}
	for _, proto := range []string{"h1", "h2"} {
		for _, tt := range tests {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				leakCheck(t)
				s := startServer(t, proto, nil, sends(tt.body, tt.codings...))
				c := newClient(t, wiredin.Chrome(), s.trust(), WithDecompression())
				for range 2 {
					resp, got := do(t, c, get(t, s.URL))
					if got != string(tt.want) {
						t.Fatalf("body is %d octets, want %d", len(got), len(tt.want))
					}
					if !resp.Uncompressed {
						t.Error("Uncompressed is false")
					}
					for _, name := range []string{"Content-Encoding", "Content-Length"} {
						if v, ok := header(resp.Header, name); ok {
							t.Errorf("%s: %s is left", name, v)
						}
					}
				}
				if n := s.opened.Load(); n != 1 {
					t.Errorf("%d connections, want the first one reused", n)
				}
			})
		}
	}
}

// TestDecompressionLeavesAlone checks the responses that arrive as the server sent them.
func TestDecompressionLeavesAlone(t *testing.T) {
	b := encode(t, "gzip", []byte("hello"))
	tests := []struct {
		name   string
		opts   []Option
		method string
		status int
		coding string
		body   []byte
	}{
		{name: "without the option", coding: "gzip", body: b},
		{name: "unknown coding", opts: []Option{WithDecompression()}, coding: "gzip, dcb", body: b},
		{name: "too many codings", opts: []Option{WithDecompression()},
			coding: "gzip" + strings.Repeat(", gzip", _maxCodings), body: b},
		{name: "part", opts: []Option{WithDecompression()}, status: http.StatusPartialContent,
			coding: "gzip", body: b[4:]},
		{name: "HEAD", opts: []Option{WithDecompression()}, method: http.MethodHead, coding: "gzip"},
		{name: "304", opts: []Option{WithDecompression()}, status: http.StatusNotModified,
			coding: "gzip"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, "h2", nil, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", tt.coding)
				if tt.status != 0 {
					w.WriteHeader(tt.status)
				}
				w.Write(tt.body)
			})
			c := newClient(t, wiredin.Chrome(), append(tt.opts, s.trust())...)
			req := get(t, s.URL)
			if tt.method != "" {
				req.Method = tt.method
			}
			resp, got := do(t, c, req)
			if got != string(tt.body) || resp.Uncompressed {
				t.Errorf("body %q, Uncompressed %v; want %q, false", got, resp.Uncompressed, tt.body)
			}
			if v, _ := header(resp.Header, "Content-Encoding"); v != tt.coding {
				t.Errorf("Content-Encoding = %q, want %q", v, tt.coding)
			}
		})
	}
}

// TestDecompressionStreams checks that what the server flushed is readable before it sends
// more, as an event stream needs.
func TestDecompressionStreams(t *testing.T) {
	for _, coding := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(coding, func(t *testing.T) {
			leakCheck(t)
			next := make(chan struct{})
			s := startServer(t, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", coding)
				w.Header().Set("Trailer", "X-Sum")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				enc := newEncoder(t, coding, w)
				for _, part := range []string{"one", "two"} {
					select {
					case <-next:
					case <-r.Context().Done():
						return
					}
					io.WriteString(enc, part)
					enc.Flush()
					w.(http.Flusher).Flush()
				}
				enc.Close()
				w.Header().Set("X-Sum", "6")
			})
			c := newClient(t, wiredin.Chrome(), s.trust(), WithDecompression())
			resp, err := c.Do(timeoutCtx(t), get(t, s.URL)) // returns before the body begins
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			for _, want := range []string{"one", "two"} {
				next <- struct{}{}
				got := make([]byte, len(want))
				if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != want {
					t.Fatalf("read %q, %v; want %q", got, err, want)
				}
			}
			if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) > 0 {
				t.Errorf("after the last part: %q, %v", rest, err)
			}
			if v, _ := header(resp.Trailer, "X-Sum"); v != "6" {
				t.Errorf("trailer = %v, want X-Sum: 6", resp.Trailer)
			}
		})
	}
}

func TestDecompressionErrors(t *testing.T) {
	text := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	for _, coding := range []string{"gzip", "deflate", "br", "zstd"} {
		whole := encode(t, coding, text)
		for name, b := range map[string][]byte{
			"cut":       whole[:len(whole)/2],
			"one octet": whole[:1],
			"not it":    []byte("\xffplain text under the wrong name"),
		} {
			t.Run(coding+"/"+name, func(t *testing.T) {
				leakCheck(t)
				s := startServer(t, "h1", nil, sends(b, coding))
				c := newClient(t, wiredin.Chrome(), s.trust(), WithDecompression())
				resp, err := c.Do(timeoutCtx(t), get(t, s.URL))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				_, err = io.ReadAll(resp.Body)
				re, ok := errors.AsType[*RequestError](err)
				if !ok || re.Phase != PhaseRead || !strings.Contains(err.Error(), "decode response body") {
					t.Fatalf("err = %v, want a *RequestError from decoding", err)
				}
				if _, again := resp.Body.Read(make([]byte, 1)); !errors.Is(again, err) {
					t.Errorf("the next Read gives %v, want the same error", again)
				}
			})
		}
	}
}

// TestDecompressionConnError checks that a body the connection cut keeps that error, and not
// the decoder's.
func TestDecompressionConnError(t *testing.T) {
	for _, coding := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(coding, func(t *testing.T) {
			leakCheck(t)
			b := encode(t, coding, bytes.Repeat([]byte("0123456789abcdef"), 4096))
			s := startServer(t, "h2", nil, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", coding)
				w.Write(b[:len(b)/2])
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			})
			c := newClient(t, wiredin.Chrome(), s.trust(), WithDecompression())
			resp, err := c.Do(timeoutCtx(t), get(t, s.URL))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, err = io.ReadAll(resp.Body)
			_, reset := errors.AsType[*StreamError](err)
			if !reset || strings.Contains(err.Error(), "decode") {
				t.Errorf("err = %v, want the *StreamError alone", err)
			}
		})
	}
}

func TestDecompressionClose(t *testing.T) {
	leakCheck(t)
	stop := make(chan struct{})
	s := startServer(t, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		enc := gzip.NewWriter(w)
		io.WriteString(enc, "one")
		enc.Flush()
		w.(http.Flusher).Flush()
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	})
	defer close(stop)
	c := newClient(t, wiredin.Chrome(), s.trust(), WithDecompression())
	resp, err := c.Do(timeoutCtx(t), get(t, s.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := resp.Body.Read(make([]byte, 1)); !errors.Is(err, ErrBodyClosed) {
		t.Errorf("Read after Close gives %v, want ErrBodyClosed", err)
	}
}

// TestDecompressionRequest checks that the option changes nothing that is sent.
func TestDecompressionRequest(t *testing.T) {
	leakCheck(t)
	s := startServer(t, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("Accept-Encoding"))
	})
	for _, name := range []string{"chrome", "firefox", "dotnet-10"} {
		_, plain := do(t, newClient(t, preset(t, name, nil), s.trust()), get(t, s.URL))
		_, decoding := do(t, newClient(t, preset(t, name, nil), s.trust(), WithDecompression()),
			get(t, s.URL))
		if plain != decoding {
			t.Errorf("%s: Accept-Encoding = %q with the option, %q without", name, decoding, plain)
		}
	}
}

func TestDecompressionRoundTripper(t *testing.T) {
	leakCheck(t)
	s := startServer(t, "h1", nil, sends(encode(t, "br", []byte("hello")), "br"))
	c := newClient(t, wiredin.Chrome(), s.trust(), WithDecompression())
	resp, err := (&http.Client{Transport: c.RoundTripper()}).Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || string(b) != "hello" {
		t.Fatalf("body %q, %v", b, err)
	}
	if !resp.Uncompressed || resp.ContentLength != -1 || resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("Uncompressed %v, ContentLength %d, header %v; want true, -1, no Content-Encoding",
			resp.Uncompressed, resp.ContentLength, resp.Header)
	}
}
