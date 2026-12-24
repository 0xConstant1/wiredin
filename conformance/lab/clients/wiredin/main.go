// wiredinclient fetches each URL with a wiredin preset or a captured stack profile,
// one client per process: wiredinclient PROFILE TAG SLEEP URL... Connections are
// pooled across the URLs and share one session cache, except for oneShot
// profiles; HTTP/2 when ALPN picks it, else HTTP/1.1. openssl makes its
// reference client's HTTP/1.0 request.
//
// With LAB_HTTP set, one httpc.Client built from the profile sends every URL
// with its reference client's caller headers, so the rest of the wire is the
// profile's HTTP stack. "post:URL" POSTs 1 KiB, "late:URL" does with its
// first octet 500 ms late, and "hold:URL"s are sent at once, their bodies
// read 3 s later. LAB_HTTP=nav GETs with the browser's navigation stack.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	wiredin "github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc"
	"golang.org/x/net/http2"
)

const _exitDelay = 100 * time.Millisecond

// transport sends each request on a pooled HTTP/2 connection when the host
// negotiated h2, else through an HTTP/1.1 transport that takes the
// connection already dialled.
type transport struct {
	cfg     *tls.Config
	profile wiredin.Profile
	h1      *http.Transport
	h2      *http2.Transport
	mu      sync.Mutex
	h2conns map[string]*http2.ClientConn
	spare   map[string]net.Conn // an h1 connection dialled to learn ALPN
	h1hosts map[string]bool
}

func (t *transport) dial(ctx context.Context, addr string) (*wiredin.UConn, error) {
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cfg := t.cfg.Clone()
	cfg.ServerName, _, _ = net.SplitHostPort(addr)
	c, err := wiredin.UClient(nc, cfg, t.profile)
	if err == nil {
		err = c.HandshakeContext(ctx)
	}
	if err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	addr := req.URL.Host
	if req.URL.Port() == "" {
		addr = net.JoinHostPort(addr, "443")
	}
	t.mu.Lock()
	cc, h1 := t.h2conns[addr], t.h1hosts[addr]
	t.mu.Unlock()
	if cc != nil && cc.CanTakeNewRequest() {
		return cc.RoundTrip(req)
	}
	if h1 {
		return t.h1.RoundTrip(req)
	}
	c, err := t.dial(req.Context(), addr)
	if err != nil {
		return nil, err
	}
	if c.ConnectionState().NegotiatedProtocol == "h2" {
		cc, err := t.h2.NewClientConn(c)
		if err != nil {
			c.Close()
			return nil, err
		}
		t.mu.Lock()
		t.h2conns[addr] = cc
		t.mu.Unlock()
		return cc.RoundTrip(req)
	}
	t.mu.Lock()
	t.spare[addr], t.h1hosts[addr] = c, true
	t.mu.Unlock()
	return t.h1.RoundTrip(req)
}

// get10 fetches raw as the openssl reference client does: one HTTP/1.0
// request, the response read until the server closes, then Close. It
// returns the status line.
func (t *transport) get10(ctx context.Context, raw, ua string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	c, err := t.dial(ctx, u.Host)
	if err != nil {
		return "", err
	}
	defer c.Close()
	fmt.Fprintf(c, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", u.RequestURI(), u.Hostname(), ua)
	resp, _ := io.ReadAll(c) // to the server's close, as SSL_read until it fails
	status, _, _ := strings.Cut(string(resp), "\r\n")
	if status == "" {
		return "", errors.New("no response")
	}
	return status, nil
}

func (t *transport) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, cc := range t.h2conns {
		cc.Close()
	}
	t.h1.CloseIdleConnections()
}

func main() {
	name, tag := os.Args[1], os.Args[2]
	sleep, _ := strconv.Atoi(os.Args[3])
	p, ok := profiles[name]
	if !ok {
		panic("unknown profile " + name)
	}
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile("/certs/ca.pem")
	pool.AppendCertsFromPEM(pem)
	if mode := os.Getenv("LAB_HTTP"); mode != "" {
		if mode == "nav" {
			name += _navSuffix
		}
		c, err := httpc.New(httpProfile(name), httpc.WithTLSConfig(&tls.Config{RootCAs: pool}))
		if err != nil {
			panic(err)
		}
		fetchHTTP(c, name, tag, os.Args[4:], os.Stdout)
		time.Sleep(time.Duration(sleep) * time.Second)
		if leaveOpen[name] {
			// The reference runtimes take this long to exit, and what the
			// client has yet to write (.NET's PING, OkHttp's GOAWAY after
			// 8474's fault) leaves meanwhile.
			time.Sleep(_exitDelay)
			return
		}
		c.Close()
		return
	}
	newClient := func() (*transport, *http.Client) {
		t := newTransport(&tls.Config{RootCAs: pool, ClientSessionCache: tls.NewLRUClientSessionCache(8)}, p())
		t.h1.DisableKeepAlives = name == "python"
		return t, &http.Client{Transport: t, Timeout: 20 * time.Second}
	}
	t, client := newClient()
	for i, raw := range os.Args[4:] {
		if oneShot[name] && i > 0 {
			t, client = newClient()
		}
		out := map[string]any{"client": "wiredin", "profile": name, "test": tag, "url": raw}
		ua := fmt.Sprintf("lab/wiredin-%s/%s", name, tag)
		if name == "openssl" {
			status, err := t.get10(context.Background(), raw, ua)
			out["ok"], out["status"] = err == nil, status
			if err != nil {
				out["error"] = err.Error()
			}
			line, _ := json.Marshal(out)
			fmt.Println(string(line))
			continue
		}
		req, _ := http.NewRequest("GET", raw, nil)
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			out["proto"], out["status"] = resp.Proto, resp.StatusCode
		}
		out["ok"] = err == nil
		if err != nil {
			out["error"] = err.Error()
		}
		line, _ := json.Marshal(out)
		fmt.Println(string(line))
		if oneShot[name] {
			t.close()
		}
	}
	time.Sleep(time.Duration(sleep) * time.Second)
	if !oneShot[name] && !leaveOpen[name] {
		t.close()
	}
}

func newTransport(cfg *tls.Config, profile wiredin.Profile) *transport {
	t := &transport{
		cfg:     cfg,
		profile: profile,
		h2conns: map[string]*http2.ClientConn{},
		spare:   map[string]net.Conn{},
		h1hosts: map[string]bool{},
	}
	t.h1 = &http.Transport{DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		t.mu.Lock()
		c := t.spare[addr]
		delete(t.spare, addr)
		t.mu.Unlock()
		if c != nil {
			return c, nil
		}
		uc, err := t.dial(ctx, addr)
		if err != nil {
			return nil, err
		}
		if uc.ConnectionState().NegotiatedProtocol == "h2" {
			uc.Close()
			return nil, errors.New("h2 negotiated on an HTTP/1.1 connection")
		}
		return uc, nil
	}}
	// A zero http2.Transport is not ready for NewClientConn.
	t.h2, _ = http2.ConfigureTransports(&http.Transport{})
	return t
}
