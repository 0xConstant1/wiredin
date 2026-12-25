package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

const _sni = "probe.test"

// lab is httpprobe serving one port's probe on loopback under a throwaway CA.
type lab struct {
	t     *testing.T
	addr  string
	out   string
	roots *x509.CertPool
}

func startLab(t *testing.T, port int) *lab {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	out := t.TempDir()
	s, err := newServer(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: caKey}, out, time.Minute, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.serve(ctx, ln, port); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	return &lab{t: t, addr: ln.Addr().String(), out: out, roots: roots}
}

// client is Go's own HTTP client; h2 picks HTTP/2 or HTTP/1.1.
func (l *lab) client(h2 bool) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: l.roots, ServerName: _sni},
		ForceAttemptHTTP2: h2,
	}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, tr
}

type request struct {
	method, path string
	body         []byte
}

// _script is the 8470 sequence: GET, GET, POST 1 KiB, GET 4 MiB.
var _script = []request{
	{method: "GET", path: "/a"},
	{method: "GET", path: "/b"},
	{method: "POST", path: "/c", body: bytes.Repeat([]byte("x"), 1024)},
	{method: "GET", path: "/big"},
}

// run sends reqs in order on one client, then closes its idle
// connections. It returns the body length of each response, or -1 for a
// failed request.
func (l *lab) run(h2 bool, reqs []request) []int {
	l.t.Helper()
	c, tr := l.client(h2)
	defer tr.CloseIdleConnections()
	var lens []int
	for _, r := range reqs {
		req, err := http.NewRequest(r.method, "https://"+l.addr+r.path, bytes.NewReader(r.body))
		if err != nil {
			l.t.Fatal(err)
		}
		if r.body == nil {
			req.Body = nil
		}
		resp, err := c.Do(req)
		if err != nil {
			lens = append(lens, -1)
			continue
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lens = append(lens, -1)
			continue
		}
		lens = append(lens, len(b))
	}
	return lens
}

// record waits for the probe's nth record for port and reads it.
func (l *lab) record(port, n int) transcript.HTTPConn {
	l.t.Helper()
	path := filepath.Join(l.out, fmt.Sprintf("%s-%d-%d.json", _sni, port, n))
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, err := os.ReadFile(path)
		if err == nil {
			var c transcript.HTTPConn
			if err := json.Unmarshal(b, &c); err != nil {
				l.t.Fatal(err)
			}
			return c
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("no record %s: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// verifyNoLeaks checks for goroutines left over once the test's cleanups,
// the lab's shutdown among them, have run.
func verifyNoLeaks(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
}

func TestNetHTTPH2Stable(t *testing.T) {
	verifyNoLeaks(t)
	l := startLab(t, 8470)
	var runs [][]string
	for n := 1; n <= 2; n++ {
		if got, want := l.run(true, _script), []int{3, 3, 3, 4 << 20}; !slices.Equal(got, want) {
			t.Fatalf("run %d: body lengths %v, want %v", n, got, want)
		}
		rec := l.record(8470, n)
		if rec.ALPN != "h2" || rec.SNI != _sni {
			t.Fatalf("run %d: ALPN %q, SNI %q", n, rec.ALPN, rec.SNI)
		}
		runs = append(runs, transcript.NormalizeHTTP(rec))
	}
	t.Logf("steps:\n%s", strings.Join(runs[0], "\n"))
	if !slices.Equal(runs[0], runs[1]) {
		t.Fatalf("two runs differ:\n%s\n---\n%s", strings.Join(runs[0], "\n"), strings.Join(runs[1], "\n"))
	}
	steps := strings.Join(runs[0], "\n")
	for _, want := range []string{
		"alpn:h2,http/1.1\ns:settings 3=100\nc:settings ",
		"c:headers s1 end_stream end_headers\nc:hf ",
		"c:hf idx:2 :method=GET",
		"c:hf inc:1 :authority=* h=v",
		"c:headers s3 end_stream end_headers",
		"c:headers s5 end_headers",
		"c:data s5 len=1024 end_stream",
		"c:headers s7 end_stream end_headers",
		"close:close_notify",
	} {
		if !strings.Contains(steps, want) {
			t.Errorf("steps lack %q", want)
		}
	}
}

func TestNetHTTPH1(t *testing.T) {
	verifyNoLeaks(t)
	l := startLab(t, 8477)
	if got, want := l.run(false, _script), []int{3, 3, 3, 4 << 20}; !slices.Equal(got, want) {
		t.Fatalf("body lengths %v, want %v", got, want)
	}
	rec := l.record(8477, 1)
	got := transcript.NormalizeHTTP(rec)
	want := []string{"alpn:-", "c:h1 GET /a HTTP/1.1", "c:h1h Host: *", "c:h1h User-Agent: *", "c:h1h Accept-Encoding: gzip"}
	if !slices.Equal(got[:len(want)], want) {
		t.Errorf("steps start %q, want %q", got[:len(want)], want)
	}
	if !slices.Contains(got, "c:h1body length=1024") || got[len(got)-1] != "close:close_notify" {
		t.Errorf("steps:\n%s", strings.Join(got, "\n"))
	}
	if len(rec.Requests) != 4 {
		t.Errorf("%d requests on one connection, want 4", len(rec.Requests))
	}
	// Records holds every octet of the requests, one record at a time.
	var sent, read int
	for _, r := range rec.Requests {
		sent += len(r.Head) + int(r.BodyLen)
	}
	for _, n := range rec.Records {
		read += n
	}
	if read != sent || len(rec.Records) < len(rec.Requests) {
		t.Errorf("records %v hold %d octets, want %d", rec.Records, read, sent)
	}
}

// TestStaleH1 checks 8482's HTTP/1.1 twist: a POST, or a GET of _stalePath, on a
// connection that carried a request meets a close in place of a response.
func TestStaleH1(t *testing.T) {
	tests := []struct {
		name string
		give request
	}{
		{name: "post", give: request{method: "POST", path: "/b", body: []byte("x")}},
		{name: "get", give: request{method: "GET", path: _stalePath}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifyNoLeaks(t)
			l := startLab(t, 8482)
			l.run(false, []request{{method: "GET", path: "/a"}, tt.give})
			rec := l.record(8482, 1)
			if len(rec.Requests) != 2 || rec.Close.How != "server" {
				t.Fatalf("%d requests, close %q; want 2 and server", len(rec.Requests), rec.Close.How)
			}
			want := tt.give.method + " " + tt.give.path + " "
			if !strings.HasPrefix(rec.Requests[1].Head, want) || rec.Requests[1].Body != "" {
				t.Errorf("second request %+v, want %q's head alone", rec.Requests[1], want)
			}
		})
	}
}

// TestTwists checks each HTTP/2 probe's server side against Go's client:
// the frame the probe sends shows among the steps where the client met it.
func TestTwists(t *testing.T) {
	get := []request{{method: "GET", path: "/a"}, {method: "GET", path: "/b"}}
	tests := []struct {
		name  string
		port  int
		give  []request
		want  []int    // body lengths; -1: failed
		steps []string // in order, not necessarily adjacent
		also  []string // anywhere
	}{
		{
			name:  "late settings",
			port:  8471,
			give:  get,
			want:  []int{3, 3},
			steps: []string{"c:settings ", "c:headers s1", "s:settings 3=100", "close:close_notify"},
		},
		{
			name:  "http/1.1 required by path",
			port:  8470,
			give:  []request{{method: "GET", path: "/a"}, {method: "GET", path: _h1RequiredPath}},
			want:  []int{3, -1},
			steps: []string{"c:headers s1", "c:headers s3", "s:rst s3 HTTP_1_1_REQUIRED", "close:"},
		},
		{
			name:  "table size",
			port:  8472,
			give:  get,
			want:  []int{3, 3},
			steps: []string{"s:settings 1=0,3=100", "c:headers s1", "s:settings 1=1024", "c:headers s3", "close:close_notify"},
			// Whether Go's encoder empties its table in the first block or
			// the second is a race between its read loop and the request.
			also: []string{"c:hf size=0"},
		},
		{
			name:  "goaway",
			port:  8473,
			give:  get,
			want:  []int{3, 3},
			steps: []string{"c:headers s1", "s:goaway last=1 NO_ERROR", "close:"},
		},
		{
			name:  "malformed",
			port:  8474,
			give:  get[:1],
			want:  []int{-1},
			steps: []string{"c:headers s1", "s:settings len=5", "close:"},
		},
		{
			name:  "push",
			port:  8475,
			give:  get[:1],
			want:  []int{-1},
			steps: []string{"c:headers s1", "s:push_promise s1 promised=2", "close:"},
		},
		{
			name:  "table 64 KiB",
			port:  8480,
			give:  get,
			want:  []int{3, 3},
			steps: []string{"s:settings 1=65536,3=100", "c:headers s1", "c:headers s3", "close:close_notify"},
		},
		{
			name:  "no settings",
			port:  8484,
			give:  get[:1],
			want:  []int{-1},
			steps: []string{"c:headers s1", "close:"},
		},
		{
			name:  "table 1 MiB",
			port:  8486,
			give:  get,
			want:  []int{3, 3},
			steps: []string{"s:settings 1=1048576,3=100", "c:headers s1", "c:headers s3", "close:close_notify"},
		},
		{
			name:  "stale post",
			port:  8481,
			give:  []request{get[0], {method: "POST", path: "/b", body: []byte("x")}},
			want:  []int{3, -1},
			steps: []string{"c:headers s1", "c:headers s3", "close:server"},
		},
		{
			name: "refused then stale",
			port: 8479,
			give: append(get, get...),
			// Go resends a refused request but not one the stale close cut.
			want:  []int{3, -1, 3, -1},
			steps: []string{"c:headers s1", "s:rst s1 REFUSED_STREAM", "c:headers s3", "c:headers s5", "close:server"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifyNoLeaks(t)
			l := startLab(t, tt.port)
			if got := l.run(true, tt.give); !slices.Equal(got, tt.want) {
				t.Errorf("body lengths %v, want %v", got, tt.want)
			}
			got := transcript.NormalizeHTTP(l.record(tt.port, 1))
			rest := got
			for _, w := range tt.steps {
				i := slices.IndexFunc(rest, func(s string) bool { return strings.HasPrefix(s, w) })
				if i < 0 {
					t.Fatalf("no %q in order in:\n%s", w, strings.Join(got, "\n"))
				}
				rest = rest[i+1:]
			}
			for _, w := range tt.also {
				if !slices.Contains(got, w) {
					t.Errorf("no %q in:\n%s", w, strings.Join(got, "\n"))
				}
			}
		})
	}
}

// TestPage checks that a browser's page load gets a connection of its own,
// marked Page and spared the port's twist, so the next request opens another.
func TestPage(t *testing.T) {
	tests := []struct {
		name string
		port int
		h2   bool
	}{
		{name: "h2", port: 8479, h2: true},
		{name: "h1", port: 8477},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifyNoLeaks(t)
			l := startLab(t, tt.port)
			got := l.run(tt.h2, []request{{method: "GET", path: _pagePath}, {method: "GET", path: "/a"}})
			if want := []int{len(_page), 3}; !slices.Equal(got, want) {
				t.Errorf("body lengths %v, want %v", got, want)
			}
			if !l.record(tt.port, 1).Page {
				t.Error("the page's connection is not marked Page")
			}
			if l.record(tt.port, 2).Page {
				t.Error("the next connection is marked Page")
			}
		})
	}
}

func TestResponse(t *testing.T) {
	tests := []struct {
		sni, path, ctype string
		size             int
	}{
		{sni: "http-chrome.lab", path: "/api?t=caps", ctype: "text/plain", size: 3},
		{sni: "http-chrome.lab", path: _pagePath, ctype: "text/html", size: len(_page)},
		{path: _devicePath, ctype: "text/html; charset=utf-8", size: len(_devicePage)},
		{path: _againPath, ctype: "text/html; charset=utf-8", size: len(_devicePage)},
		{path: _typedPrefix + "1", ctype: "text/html; charset=utf-8", size: len(_devicePage)},
		{path: _tapPrefix + "0", ctype: "text/html; charset=utf-8", size: len(_devicePage)},
		{sni: "http-chrome-nav.lab", path: "/api?t=caps", ctype: "text/html", size: len(_page)},
		{sni: "http-chrome-nav.lab", path: "/big", ctype: "text/html", size: _bigSize},
	}
	for _, tt := range tests {
		ctype, body := response(tt.sni, tt.path)
		if ctype != tt.ctype || len(body) != tt.size {
			t.Errorf("response(%q, %q) = %s, %d octets, want %s, %d", tt.sni, tt.path, ctype, len(body), tt.ctype, tt.size)
		}
	}
}

// TestFaults checks that each fault reaches Go's client after the response's
// body, and that a client that reads past one gets the response's end.
func TestFaults(t *testing.T) {
	// The one Go's client lets pass.
	passed := map[string]bool{"settings-push-1": true}
	for name := range _faults {
		t.Run(name, func(t *testing.T) {
			verifyNoLeaks(t)
			l := startLab(t, 8483)
			got := l.run(true, []request{{method: "GET", path: _faultPrefix + name}})
			rec := l.record(8483, 1)
			steps := transcript.NormalizeHTTP(rec)
			if !slices.Contains(steps, "s:fault "+name) {
				t.Errorf("no fault in:\n%s", strings.Join(steps, "\n"))
			}
			if want := map[bool]int{true: 3, false: -1}[passed[name]]; got[0] != want {
				t.Errorf("body length %d, want %d:\n%s", got[0], want, strings.Join(steps, "\n"))
			}
		})
	}
}

// TestRefuseAll checks that 8485 refuses every stream but the page's.
func TestRefuseAll(t *testing.T) {
	verifyNoLeaks(t)
	l := startLab(t, 8485)
	got := l.run(true, []request{{method: "GET", path: _pagePath}, {method: "GET", path: "/a"}})
	if want := []int{len(_page), -1}; !slices.Equal(got, want) {
		t.Errorf("body lengths %v, want %v", got, want)
	}
	steps := transcript.NormalizeHTTP(l.record(8485, 2))
	n := 0
	for _, s := range steps {
		if strings.HasSuffix(s, " REFUSED_STREAM") {
			n++
		}
	}
	if n < 2 {
		t.Errorf("%d refusals, want the first try and at least one more:\n%s", n, strings.Join(steps, "\n"))
	}
}
