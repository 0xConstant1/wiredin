package h1

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// TestExpect checks when a request with Expect: 100-continue sends its body, and that a
// connection whose body stayed back is not reused.
func TestExpect(t *testing.T) {
	const (
		ok  = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
		no  = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
		cnt = "HTTP/1.1 100 Continue\r\n\r\n"
	)
	onSuccess := wiredin.ExpectPolicy{Timeout: time.Minute, BodyOnSuccess: true}
	tests := []struct {
		name     string
		policy   wiredin.ExpectPolicy
		answer   string // to the head
		wantBody bool
		reused   bool
	}{
		{name: "continue", answer: cnt, wantBody: true, reused: true},
		{name: "timeout", policy: wiredin.ExpectPolicy{Timeout: 20 * time.Millisecond},
			wantBody: true, reused: true},
		{name: "success", policy: onSuccess, answer: ok, wantBody: true, reused: true},
		{name: "failure", policy: onSuccess, answer: no},
		{name: "success without the body",
			policy: wiredin.ExpectPolicy{Timeout: time.Minute}, answer: ok},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cnc, snc := net.Pipe()
			defer snc.Close()
			got := make(chan string, 1)
			go func() {
				defer close(got)
				buf := make([]byte, 4096)
				n, err := snc.Read(buf)
				if err != nil || !strings.HasSuffix(string(buf[:n]), "\r\n\r\n") {
					got <- "head: " + string(buf[:n])
					return
				}
				if tt.answer != "" {
					_, _ = io.WriteString(snc, tt.answer)
				}
				_ = snc.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, _ = io.ReadFull(snc, buf[:4])
				if tt.answer == "" || tt.answer == cnt {
					_, _ = io.WriteString(snc, ok)
				}
				got <- string(buf[:n])
			}()
			policy := tt.policy
			req := &wire.Request{
				Method: "POST", Authority: "example.com", Path: "/", ContentLength: 4,
				Body:   bodyOf("data"),
				Header: []wiredin.HeaderField{{Name: "Expect", Value: "100-continue"}},
				Expect: &policy,
			}
			released := false
			c := New(cnc, wiredin.H1Stack{})
			resp, err := c.RoundTrip(context.Background(), req, func(*Conn) { released = true })
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if released != tt.reused {
				t.Errorf("released = %t, want %t", released, tt.reused)
			}
			want := ""
			if tt.wantBody {
				want = "data"
			}
			if b := <-got; b != want {
				t.Errorf("server read body %q, want %q", b, want)
			}
		})
	}
}

// TestExpectComputed checks which bodies get curl's own Expect header.
func TestExpectComputed(t *testing.T) {
	tests := []struct {
		name   string
		length int64
		want   bool
	}{
		{name: "at the threshold", length: 4},
		{name: "above", length: 5, want: true},
		{name: "unknown length", length: -1, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(nil, wiredin.H1Stack{})
			head := string(c.appendHead(nil, &wire.Request{
				Method: "POST", Authority: "example.com", Path: "/", ContentLength: tt.length,
				Body:   bodyOf("x"),
				Expect: &wiredin.ExpectPolicy{Above: 4},
			}, nil))
			if got := strings.Contains(head, "Expect: 100-continue\r\n"); got != tt.want {
				t.Errorf("head %q, want Expect = %t", head, tt.want)
			}
		})
	}
}
