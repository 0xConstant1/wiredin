package httpc_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc"
)

// exampleServer answers with the protocol and the header names that tell the examples apart.
func exampleServer() (*httptest.Server, *tls.Config) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, r.Proto, r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("X-Api-Key"))
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return s, &tls.Config{RootCAs: roots}
}

func ExampleClient_RoundTripper() {
	s, cfg := exampleServer()
	defer s.Close()

	c, err := httpc.New(wiredin.Chrome(), httpc.WithTLSConfig(cfg))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer c.Close()

	resp, err := (&http.Client{Transport: c.RoundTripper()}).Get(s.URL)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("%d %s", resp.StatusCode, body)
	// Output: 200 HTTP/2.0 cors
}

func ExampleClient_Do() {
	s, cfg := exampleServer()
	defer s.Close()

	c, err := httpc.New(wiredin.Firefox(), httpc.WithTLSConfig(cfg))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer c.Close()

	req, err := httpc.NewRequest("GET", s.URL, []httpc.Field{
		{Name: "X-Api-Key", Value: "secret"},
		{Name: "Accept", Value: "application/json"},
	}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("%d %s", resp.StatusCode, body)
	// Output: 200 HTTP/2.0 cors secret
}

// A -nav stack opens a page as the browser's address bar does.
func ExampleNew_navigation() {
	s, cfg := exampleServer()
	defer s.Close()

	p := wiredin.Chrome()
	p.HTTP, _ = wiredin.HTTPStackByName("chrome-nav")
	c, err := httpc.New(p, httpc.WithTLSConfig(cfg))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer c.Close()

	resp, err := (&http.Client{Transport: c.RoundTripper()}).Get(s.URL)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("%d %s", resp.StatusCode, body)
	// Output: 200 HTTP/2.0 navigate
}

// The client docs/http-stack.md builds: OkHttp's hello with an HTTP stack of its own.
func ExampleNew_ownStack() {
	s, cfg := exampleServer()
	defer s.Close()

	p, err := wiredin.Preset("okhttp-jvm-25")
	if err != nil {
		fmt.Println(err)
		return
	}
	p.Name = "acme-sync"
	p.HTTP = wiredin.HTTPStack{
		H1: wiredin.H1Stack{
			Headers: wiredin.HeaderTemplate{
				{Name: "Host", Kind: wiredin.FieldComputed, Pin: true},
				{Name: "User-Agent", Value: "acme-sync/2.1", Kind: wiredin.FieldDefault, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: wiredin.FieldDefault},
				{Kind: wiredin.FieldCaller},
				{Name: "Content-Length", Kind: wiredin.FieldComputed},
			},
		},
		H2: &wiredin.H2Stack{
			Settings: []wiredin.H2Setting{
				{ID: wiredin.SettingEnablePush, Value: 0},
				{ID: wiredin.SettingInitialWindowSize, Value: 1 << 20},
			},
			ConnWindowIncrement: 15 << 20,
			PseudoOrder: [4]wiredin.PseudoHeader{
				wiredin.PseudoMethod, wiredin.PseudoScheme, wiredin.PseudoAuthority, wiredin.PseudoPath,
			},
			Headers: wiredin.HeaderTemplate{
				{Name: "user-agent", Value: "acme-sync/2.1", Kind: wiredin.FieldDefault, Pin: true},
				{Name: "accept", Value: "*/*", Kind: wiredin.FieldDefault},
				{Kind: wiredin.FieldCaller},
				{Name: "content-length", Kind: wiredin.FieldComputed},
			},
			HPACK: wiredin.HPACKPolicy{
				Huffman:     wiredin.HuffmanShorter,
				IndexStatic: wiredin.StaticSpan(1, 61),
				Insert:      wiredin.InsertRegular,
			},
		},
		Conn: wiredin.ConnPolicy{
			IdleTimeout:  90 * time.Second,
			TCPKeepAlive: 30 * time.Second,
			Retry: wiredin.RetryPolicy{
				H1Stale: wiredin.Resend{Mode: wiredin.RetrySafe},
				H2Stale: wiredin.Resend{Mode: wiredin.RetrySafe},
			},
		},
	}
	c, err := httpc.New(p, httpc.WithTLSConfig(cfg))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer c.Close()

	req, err := httpc.NewRequest("GET", s.URL, []httpc.Field{
		{Name: "X-Api-Key", Value: "secret"},
	}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("%d %s", resp.StatusCode, body)
	// Output: 200 HTTP/2.0  secret
}
