package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wiredin "github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc"
)

func TestTransportProtocols(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, r.Proto)
		}))
		s.EnableHTTP2 = proto == "h2"
		s.StartTLS()
		defer s.Close()
		for name, p := range profiles {
			tr := newTransport(&tls.Config{RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}, p())
			c := &http.Client{Transport: tr}
			for range 2 {
				resp, err := c.Get(s.URL)
				if err != nil {
					t.Fatalf("%s over %s: %v", name, proto, err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				want := "HTTP/1.1"
				if proto == "h2" && offersH2(p()) {
					want = "HTTP/2.0"
				}
				if string(b) != want {
					t.Errorf("%s over %s: served %s", name, proto, b)
				}
			}
			tr.close()
		}
	}
}

func offersH2(p wiredin.Profile) bool {
	for _, e := range p.Spec().Extensions {
		if a, ok := e.(*wiredin.ALPNExtension); ok && slices.Contains(a.Protocols, "h2") {
			return true
		}
	}
	return false
}

func TestStackProfilesOfferH2(t *testing.T) {
	for name, want := range map[string]bool{"dotnet": true, "okhttp": true, "python": false, "curl": false} {
		if got := offersH2(profiles[name]()); got != want {
			t.Errorf("%s offers h2: %v, want %v", name, got, want)
		}
	}
}

// TestFetchModes checks the URL prefixes and the navigation profiles: what
// each sends, and that a held body is read after the requests behind it.
func TestFetchModes(t *testing.T) {
	type seen struct{ method, path, mode string }
	var mu sync.Mutex
	var got []seen
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, seen{r.Method, fmt.Sprintf("%s %d", r.URL.Path, n), r.Header.Get("Sec-Fetch-Mode")})
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tlsConf := &tls.Config{RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	tests := []struct {
		name string
		urls []string
		want []seen
		took time.Duration
	}{
		{name: "dotnet", urls: []string{"late:" + s.URL + "/l"}, want: []seen{{"POST", "/l 1024", ""}}, took: _lateBody},
		{
			name: "chrome", urls: []string{"hold:" + s.URL + "/a", "hold:" + s.URL + "/b"},
			want: []seen{{"GET", "/a 0", "cors"}, {"GET", "/b 0", "cors"}}, took: _holdTime,
		},
		{name: "chrome-nav", urls: []string{s.URL + "/a", "post:" + s.URL + "/b"}, want: []seen{{"GET", "/a 0", "navigate"}}},
		{
			name: "safari-nav", urls: []string{"warned:" + s.URL + "/a", "link:" + s.URL + "/b"},
			want: []seen{{"GET", "/a 0", "navigate"}, {"GET", "/b 0", "navigate"}},
		},
		{name: "firefox-nav", urls: []string{s.URL + "/a", "post:" + s.URL + "/b"}, want: []seen{{"GET", "/a 0", "navigate"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got = nil
			c, err := httpc.New(httpProfile(tt.name), httpc.WithTLSConfig(tlsConf))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var out strings.Builder
			start := time.Now()
			fetchHTTP(c, tt.name, "t", tt.urls, &out)
			if strings.Contains(out.String(), `"ok":false`) {
				t.Fatalf("failed: %s", out.String())
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(got, tt.want) || time.Since(start) < tt.took {
				t.Errorf("server saw %v after %v, want %v after %v", got, time.Since(start), tt.want, tt.took)
			}
		})
	}
}

func TestFetchOrigin(t *testing.T) {
	req, err := (&script{name: "chrome"}).request("https://http-wiredin-chrome-idle.lab:8478/api")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := req.Header[0].Value, "https://http-chrome-idle.lab:8478/lab/page"; got != want {
		t.Errorf("Referer %q, want %q", got, want)
	}
}

func TestFetchHTTP(t *testing.T) {
	type seen struct{ method, proto, ua, contentType, origin string }
	var got []seen
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		got = append(got, seen{r.Method, r.Proto, r.UserAgent(), r.Header.Get("Content-Type"), r.Header.Get("Origin")})
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tlsConf := &tls.Config{RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	tests := []struct {
		name, ua, proto, origin string
	}{
		{name: "dotnet", ua: "lab/dotnet/t", proto: "HTTP/2.0"},
		{name: "dotnet6", ua: "lab/dotnet/t", proto: "HTTP/2.0"},
		{name: "okhttp", ua: "lab/okhttp/t", proto: "HTTP/2.0"},
		{name: "python", ua: "lab/python/t", proto: "HTTP/1.1"},
		{name: "openssl", ua: "lab/openssl/t", proto: "HTTP/1.0"},
		{name: "curl", ua: "lab/curl/t", proto: "HTTP/2.0"},
		{
			name:   "chrome",
			ua:     profiles["chrome"]().HTTP.H2.Headers[3].Value,
			proto:  "HTTP/2.0",
			origin: s.URL,
		},
		{
			name:   "firefox",
			ua:     profiles["firefox"]().HTTP.H2.Headers[0].Value,
			proto:  "HTTP/2.0",
			origin: s.URL,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got = nil
			c, err := httpc.New(httpProfile(tt.name), httpc.WithTLSConfig(tlsConf))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var out strings.Builder
			fetchHTTP(c, tt.name, "t", []string{s.URL + "/a", "post:" + s.URL + "/b"}, &out)
			if strings.Contains(out.String(), `"ok":false`) {
				t.Fatalf("failed: %s", out.String())
			}
			want := []seen{
				{"GET", tt.proto, tt.ua, "", ""},
				{"POST", tt.proto, tt.ua, "application/octet-stream", tt.origin},
			}
			if !slices.Equal(got, want) {
				t.Errorf("server saw %v, want %v", got, want)
			}
		})
	}
}
