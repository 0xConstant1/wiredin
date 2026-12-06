package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	wiredin "github.com/0xConstant1/wiredin"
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
