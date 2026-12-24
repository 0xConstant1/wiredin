package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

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
	port := s.URL[strings.LastIndex(s.URL, ":")+1:]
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
			origin: "https://http-chrome.lab:" + port,
		},
		{
			name:   "firefox",
			ua:     profiles["firefox"]().HTTP.H2.Headers[0].Value,
			proto:  "HTTP/2.0",
			origin: "https://http-firefox.lab:" + port,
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
