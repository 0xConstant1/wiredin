package httpc

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
)

// TestCloseDuringRead closes a body from another goroutine while Read waits for a server that
// went quiet, as net/http's users do to give a response up.
func TestCloseDuringRead(t *testing.T) {
	// Each closes a TLS connection in its own way.
	presets := []string{"chrome", "firefox", "safari", "dotnet-10", "okhttp-jvm-25", "curl-8.23"}
	for _, preset := range presets {
		for _, tt := range []struct{ proto, coding string }{
			{"h1", ""}, {"h1", "gzip"}, {"h2", ""}, {"h2", "gzip"},
		} {
			proto, coding := tt.proto, tt.coding
			t.Run(preset+"/"+proto+"/"+coding, func(t *testing.T) {
				p, err := wiredin.Preset(preset)
				if err != nil {
					t.Fatal(err)
				}
				leakCheck(t)
				s := startServer(t, proto, nil, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/next" {
						io.WriteString(w, "next")
						return
					}
					var out flushWriter = nopFlusher{w}
					if coding != "" {
						w.Header().Set("Content-Encoding", coding)
						out = gzip.NewWriter(w)
					}
					io.WriteString(out, "one")
					out.Flush()
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				})
				c := newClient(t, p, s.trust(), WithDecompression())
				resp, err := c.Do(timeoutCtx(t), get(t, s.URL))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(resp.Body, make([]byte, 3)); err != nil {
					t.Fatal(err)
				}
				read := make(chan error, 1)
				go func() {
					_, err := resp.Body.Read(make([]byte, 1))
					read <- err
				}()
				time.Sleep(20 * time.Millisecond) // for Read to wait
				if err := resp.Body.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				select {
				case err := <-read:
					if !errors.Is(err, ErrBodyClosed) {
						t.Errorf("the Read that Close ended gives %v, want ErrBodyClosed", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("Close left Read waiting")
				}
				if _, got := do(t, c, get(t, s.URL+"/next")); got != "next" {
					t.Errorf("the next request got %q", got)
				}
				want := int32(1)
				if proto == "h1" {
					want = 2 // its connection ends with the response
				}
				if n := s.opened.Load(); n != want {
					t.Errorf("%d connections, want %d", n, want)
				}
			})
		}
	}
}

// TestCloseRacesEnd closes bodies as their last octets are read. Whichever comes first, the
// connection must serve the requests after it.
func TestCloseRacesEnd(t *testing.T) {
	for _, proto := range []string{"h1", "h2"} {
		t.Run(proto, func(t *testing.T) {
			leakCheck(t)
			s := startServer(t, proto, nil, func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, "one")
				w.(http.Flusher).Flush() // chunked over HTTP/1
				io.WriteString(w, "two")
			})
			c := newClient(t, wiredin.Chrome(), s.trust())
			for range 100 {
				resp, err := c.Do(timeoutCtx(t), get(t, s.URL))
				if err != nil {
					t.Fatal(err)
				}
				read := make(chan error, 1)
				go func() {
					_, err := io.ReadAll(resp.Body)
					read <- err
				}()
				resp.Body.Close()
				if err := <-read; err != nil && !errors.Is(err, ErrBodyClosed) {
					t.Fatalf("Read gives %v, want the end or ErrBodyClosed", err)
				}
			}
			if _, got := do(t, c, get(t, s.URL)); got != "onetwo" {
				t.Errorf("the last request got %q", got)
			}
		})
	}
}

// nopFlusher is a flushWriter that adds no coding.
type nopFlusher struct{ io.Writer }

func (nopFlusher) Flush() error { return nil }
func (nopFlusher) Close() error { return nil }
