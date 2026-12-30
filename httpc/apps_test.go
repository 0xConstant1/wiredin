package httpc

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin"
)

var _traceparent = regexp.MustCompile(`00-[0-9a-f]{32}-[0-9a-f]{16}-00`)

// TestAppHeads has the request heads the apps sent the lab's indexer (lab/appprobe).
func TestAppHeads(t *testing.T) {
	tests := []struct {
		name   string
		preset string
		stack  string // in place of the preset's
		header []Field
		want   string // TRACE stands for a traceparent
	}{
		{
			name: "nzbget", preset: "nzbget-26.3",
			want: "GET /api?t=caps HTTP/1.0\r\nUser-Agent: nzbget/26.3\r\nHost: h1.lab\r\nAccept: */*\r\n" +
				"Accept-Encoding: gzip\r\nConnection: close\r\n\r\n",
		},
		{
			name: "prowlarr", preset: "prowlarr-3.1",
			want: "GET /api?t=caps HTTP/1.1\r\nHost: h1.lab\r\n" +
				"User-Agent: Prowlarr/3.1.0.5799 (alpine 3.24.4)\r\n" +
				"Accept: application/rss+xml, text/rss+xml, application/xml, text/xml\r\n" +
				"Accept-Encoding: gzip, br\r\ntraceparent: TRACE\r\n\r\n",
		},
		{
			name: "prowlarr after a redirect that set a cookie", preset: "prowlarr-3.1",
			header: []Field{{Name: "Cookie", Value: "lab=1"}},
			want: "GET /api?t=caps HTTP/1.1\r\nHost: h1.lab\r\n" +
				"User-Agent: Prowlarr/3.1.0.5799 (alpine 3.24.4)\r\nCookie: lab=1\r\n" +
				"Accept: application/rss+xml, text/rss+xml, application/xml, text/xml\r\n" +
				"Accept-Encoding: gzip, br\r\ntraceparent: TRACE\r\n\r\n",
		},
		{
			name: "nzbhydra2", preset: "nzbhydra2-9.4",
			header: []Field{{Name: "Authorization", Value: "Basic dXNlcjpwdw=="}},
			want: "GET /api?t=caps HTTP/1.1\r\nAuthorization: Basic dXNlcjpwdw==\r\n" +
				"Accept: application/xml\r\nUser-Agent: NZBHydra2 9.4.0\r\n" +
				"Content-Type: application/xml\r\nHost: h1.lab\r\nConnection: Keep-Alive\r\n" +
				"Accept-Encoding: gzip\r\n\r\n",
		},
		{
			name: "nzbhydra2 downloads an NZB", preset: "nzbhydra2-9.4", stack: "nzbhydra2-nzb",
			want: "GET /api?t=caps HTTP/1.1\r\nUser-Agent: NZBHydra2\r\nHost: h1.lab\r\n" +
				"Connection: Keep-Alive\r\nAccept-Encoding: gzip\r\n\r\n",
		},
		{
			name: "sabnzbd", preset: "sabnzbd-5.2",
			header: []Field{{Name: "Authorization", Value: "Basic dXNlcjpwdw=="}},
			want: "GET /api?t=caps HTTP/1.1\r\nHost: h1.lab\r\nUser-Agent: SABnzbd/5.2.1\r\n" +
				"Accept-Encoding: gzip\r\nAuthorization: Basic dXNlcjpwdw==\r\n" +
				"Connection: close\r\n\r\n",
		},
		{
			name: "sabnzbd reads a feed", preset: "sabnzbd-5.2", stack: "sabnzbd-rss",
			header: []Field{{Name: "Authorization", Value: "Basic dXNlcjpwdw=="}},
			want: "GET /api?t=caps HTTP/1.1\r\nHost: h1.lab\r\nUser-Agent: SABnzbd/5.2.1\r\n" +
				"Accept-Encoding: gzip, deflate\r\nAuthorization: Basic dXNlcjpwdw==\r\n" +
				"Accept: application/atom+xml,application/rdf+xml,application/rss+xml," +
				"application/x-netcdf,application/xml;q=0.9,text/xml;q=0.2,*/*;q=0.1\r\n" +
				"A-Im: feed\r\nConnection: close\r\n\r\n",
		},
		{
			name: "sabnzbd searches after a redirect that set a cookie", preset: "sabnzbd-search-5.2",
			header: []Field{{Name: "Cookie", Value: "lab=1"}},
			want: "GET /api?t=caps HTTP/1.1\r\nHost: h1.lab\r\nUser-Agent: SABnzbd/5.2.1\r\n" +
				"Accept-Encoding: gzip, deflate\r\nAccept: */*\r\nConnection: keep-alive\r\n" +
				"Cookie: lab=1\r\n\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			p := preset(t, tt.preset, nil)
			if tt.stack != "" {
				p.HTTP, _ = wiredin.HTTPStackByName(tt.stack)
			}
			head := <-headOf(t, p, tt.header)
			if got := _traceparent.ReplaceAllString(head, "TRACE"); got != tt.want {
				t.Errorf("head\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}

// headOf sends a request for http://h1.lab/api?t=caps and returns its head.
func headOf(t *testing.T, p wiredin.Profile, header []Field) <-chan string {
	t.Helper()
	heads := make(chan string, 1)
	ln := listen(t)
	serveConns(t, ln, func(_ int, conn net.Conn) {
		var head strings.Builder
		br := bufio.NewReader(conn)
		for !strings.HasSuffix(head.String(), "\r\n\r\n") {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
		}
		heads <- head.String()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	req := get(t, "http://"+ln.Addr().String()+"/api?t=caps")
	req.Header = append([]Field{{Name: "Host", Value: "h1.lab"}}, header...)
	resp, err := newClient(t, p).Do(timeoutCtx(t), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	return heads
}

func TestTraceparent(t *testing.T) {
	leakCheck(t)
	p := preset(t, "prowlarr-3.1", nil)
	trace := func(header []Field) string {
		return _traceparent.FindString(<-headOf(t, p, header))
	}
	first, second := trace(nil), trace(nil)
	if first == "" || first == second {
		t.Errorf("traceparents %q and %q, want one of its own for each request", first, second)
	}
	const own = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-00"
	if got := trace([]Field{{Name: "traceparent", Value: own}}); got != own {
		t.Errorf("the caller's traceparent went out as %q", got)
	}
}

// TestHeadLines checks that NZBGet's head goes out a line at a time, before the body.
func TestHeadLines(t *testing.T) {
	for _, body := range []int{0, 5} {
		t.Run(strconv.Itoa(body), func(t *testing.T) { testHeadLines(t, body) })
	}
}

func testHeadLines(t *testing.T, body int) {
	leakCheck(t)
	srv := startServer(t, "h1", nil, echo)
	d := &logDialer{}
	c := newClient(t, preset(t, "nzbget-26.3", nil), srv.trust(), WithDialer(d))
	req := get(t, srv.URL)
	if body > 0 {
		var err error
		if req, err = NewRequest(http.MethodPost, srv.URL, nil, make([]byte, body)); err != nil {
			t.Fatal(err)
		}
	}
	do(t, c, req)
	writes, _ := d.conn().log()
	// The request line, five fields and the empty line; then the close_notify.
	want := 7 + 1
	if body > 0 {
		want += 2 // Content-Length, and the body
	}
	single := 0
	for _, w := range slices.Backward(writes) {
		if len(w) != 1 {
			break
		}
		single++
	}
	if single < want {
		t.Errorf("body of %d: writes %v, want the last %d to carry a record each", body, writes, want)
	}
}

func TestTraceparentH2(t *testing.T) {
	leakCheck(t)
	got := make(chan string, 2)
	srv := startServer(t, "h2", nil, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Traceparent")
	}))
	c := newClient(t, preset(t, "prowlarr-3.1", nil), srv.trust())
	do(t, c, get(t, srv.URL))
	do(t, c, get(t, srv.URL))
	first, second := <-got, <-got
	if !_traceparent.MatchString(first) || !_traceparent.MatchString(second) || first == second {
		t.Errorf("traceparents %q and %q, want one of its own for each request", first, second)
	}
}
