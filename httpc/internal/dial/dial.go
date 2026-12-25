// Package dial opens the connections a client's TLS runs over: direct TCP, TCP to pinned
// addresses, or a tunnel through an HTTP CONNECT or SOCKS5 proxy.
package dial

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// _maxHeadBytes caps the proxy's answer to CONNECT.
const _maxHeadBytes = 64 << 10

var errHeadTooLarge = errors.New("proxy response head is larger than 64 KiB")

// HandshakeError is a proxy failing after the TCP connect to it succeeded: in its TLS, the
// CONNECT exchange or the SOCKS5 negotiation. A failed TCP connect, to the proxy or the
// origin, is not one.
type HandshakeError struct{ Err error }

func (e *HandshakeError) Error() string { return "proxy connect: " + e.Err.Error() }
func (e *HandshakeError) Unwrap() error { return e.Err }

// tcpError marks the TCP connect x/net/proxy makes to a SOCKS proxy, so a failed one is
// not taken for the proxy's handshake.
type tcpError struct{ err error }

func (e *tcpError) Error() string { return e.err.Error() }
func (e *tcpError) Unwrap() error { return e.err }

// Dialer opens the TCP connections that TLS, or a proxy handshake, runs over.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

var _ Dialer = (*net.Dialer)(nil)

// Config is what every dial of one client shares.
type Config struct {
	Dialer Dialer // nil: a net.Dialer with the profile's TCPKeepAlive
	// Timeout bounds the TCP connect, to the origin or to the proxy, pinned addresses
	// all together; the caller's ctx bounds the proxy handshake. 0: no bound.
	Timeout time.Duration
	// Profile is the hello to an https proxy, minus ALPN, and its HTTP.H1.Connect
	// template lays out the CONNECT head.
	Profile wiredin.Profile
	TLS     *tls.Config // roots for an https proxy; cloned per dial
}

// Dial returns a connection to target (host:port). With a proxy (http, https, socks5 or
// socks5h) it is a tunnel to target through the proxy. Otherwise addrs, when given, are
// the only addresses it connects to, in order, on target's port; it returns the first
// error when all fail.
//
// A failed TCP connect, to the origin or the proxy, is prefixed "dial "; a failure after
// the TCP connect to a proxy is a *HandshakeError.
func (c *Config) Dial(
	ctx context.Context, target string, proxyURL *url.URL, addrs []netip.Addr,
) (net.Conn, error) {
	if proxyURL == nil {
		return c.direct(ctx, target, addrs)
	}
	if len(addrs) > 0 {
		return nil, errors.New("pinned addresses cannot be used with a proxy")
	}
	if proxyURL.Hostname() == "" {
		return nil, fmt.Errorf("proxy URL %q has no host", proxyURL.Redacted())
	}
	switch proxyURL.Scheme {
	case "http", "https":
		return c.connect(ctx, proxyURL, target)
	case "socks5", "socks5h":
		return c.socks(ctx, proxyURL, target)
	}
	return nil, fmt.Errorf("unsupported proxy scheme %q", proxyURL.Scheme)
}

func (c *Config) direct(ctx context.Context, target string, addrs []netip.Addr) (net.Conn, error) {
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	d := c.Dialer
	if d == nil {
		d = defaultDialer(c.Profile.HTTP.Conn)
	}
	if len(addrs) == 0 {
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("dial %s: %w", target, err)
		}
		return conn, nil
	}
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", target, err)
	}
	var first error
	for _, a := range addrs {
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port))
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("dial %s: %w", target, first)
}

// defaultDialer sends no keepalive probes unless the profile's client does.
func defaultDialer(p wiredin.ConnPolicy) *net.Dialer {
	d := &net.Dialer{KeepAlive: -1}
	if p.TCPKeepAlive > 0 {
		d = &net.Dialer{KeepAliveConfig: KeepAlive(p, p.TCPKeepAlive)}
	}
	if p.TCPUserTimeout > 0 {
		d.Control = userTimeout(p.TCPUserTimeout)
	}
	return d
}

// KeepAlive is the socket's setting for probes after idle, 0 for none, as p spaces them. The
// interval matches the idle time, as Chromium sets it: Go's 15 s default would stretch a
// shorter period to 15 s, since Linux waits for the interval after each answered probe.
func KeepAlive(p wiredin.ConnPolicy, idle time.Duration) net.KeepAliveConfig {
	if idle == 0 {
		return net.KeepAliveConfig{}
	}
	interval := p.ProbeInterval
	if interval == 0 {
		interval = idle
	}
	return net.KeepAliveConfig{Enable: true, Idle: idle, Interval: interval}
}

func (c *Config) connect(ctx context.Context, proxyURL *url.URL, target string) (net.Conn, error) {
	raw, err := c.direct(ctx, proxyAddress(proxyURL), nil)
	if err != nil {
		return nil, err
	}
	conn := raw
	if proxyURL.Scheme == "https" {
		// The handshake watches ctx itself: it closes raw when ctx ends, after the alerts the
		// profile's client sends on a timeout.
		uc, err := c.proxyTLS(ctx, raw, proxyURL.Hostname())
		if err != nil {
			raw.Close()
			return nil, &HandshakeError{Err: err}
		}
		conn = uc
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	err = c.tunnel(conn, proxyURL, target)
	if !stop() {
		raw.Close()
		return nil, &HandshakeError{Err: ctx.Err()}
	}
	if err != nil {
		raw.Close()
		return nil, &HandshakeError{Err: err}
	}
	return conn, nil
}

// tunnel asks the proxy on conn for a tunnel to target.
func (c *Config) tunnel(conn net.Conn, proxyURL *url.URL, target string) error {
	if _, err := conn.Write(connectHead(c.Profile.HTTP.H1.Connect, proxyURL, target)); err != nil {
		return err
	}
	// The limit sits under the bufio.Reader, so Buffered still sees bytes past the head.
	lr := &io.LimitedReader{R: conn, N: _maxHeadBytes}
	br := bufio.NewReader(lr)
	code, reason, err := readHead(textproto.NewReader(br))
	if err != nil {
		if lr.N == 0 {
			return errHeadTooLarge
		}
		return err
	}
	if code != http.StatusOK {
		return &wire.ProxyError{StatusCode: code, Status: reason}
	}
	if br.Buffered() > 0 {
		return errors.New("proxy sent data before the tunnel opened")
	}
	return nil
}

func (c *Config) proxyTLS(
	ctx context.Context, conn net.Conn, host string,
) (*wiredin.UConn, error) {
	cfg := &tls.Config{}
	if c.TLS != nil {
		cfg = c.TLS.Clone()
	}
	cfg.ServerName = host
	p := c.Profile
	var opts []wiredin.Option
	if p.Spec != nil {
		// WithALPN fails on a hello without ALPN, so look first, and hand UClient the same
		// spec: Spec runs once per connection.
		spec := p.Spec()
		p.Spec = func() *wiredin.ClientHelloSpec { return spec }
		if spec != nil && slices.ContainsFunc(spec.Extensions, isALPN) {
			opts = append(opts, wiredin.WithALPN())
		}
	}
	uc, err := wiredin.UClient(conn, cfg, p, opts...)
	if err != nil {
		return nil, err
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uc, nil
}

func isALPN(e wiredin.Extension) bool {
	_, ok := e.(*wiredin.ALPNExtension)
	return ok
}

// connectHead lays out the CONNECT request with t, where Host and Proxy-Authorization are
// computed fields.
func connectHead(t wiredin.HeaderTemplate, proxyURL *url.URL, target string) []byte {
	computed := []wiredin.HeaderField{{Name: "Host", Value: target}}
	if u := proxyURL.User; u != nil {
		pass, _ := u.Password()
		computed = append(computed, wiredin.HeaderField{
			Name:  "Proxy-Authorization",
			Value: "Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pass)),
		})
	}
	b := make([]byte, 0, 256)
	b = append(b, "CONNECT "...)
	b = append(b, target...)
	b = append(b, " HTTP/1.1\r\n"...)
	for _, f := range layout.Merge(nil, t, nil, computed) {
		b = append(b, f.Name...)
		b = append(b, ": "...)
		b = append(b, f.Value...)
		b = append(b, "\r\n"...)
	}
	return append(b, "\r\n"...)
}

// readHead reads a response head and returns its status code and reason phrase. The
// tunnel follows the head, so a body the proxy announces is never read.
func readHead(r *textproto.Reader) (int, string, error) {
	line, err := r.ReadLine()
	if err != nil {
		return 0, "", err
	}
	proto, status, _ := strings.Cut(line, " ")
	digits, reason, _ := strings.Cut(status, " ")
	code, err := strconv.Atoi(digits)
	if !strings.HasPrefix(proto, "HTTP/1.") || len(digits) != 3 || err != nil {
		return 0, "", fmt.Errorf("malformed status line %q", line)
	}
	for {
		line, err := r.ReadLine()
		if err != nil {
			return 0, "", err
		}
		if line == "" {
			return code, reason, nil
		}
	}
}

// socks dials target through a SOCKS5 proxy, which resolves the name under both schemes.
func (c *Config) socks(ctx context.Context, proxyURL *url.URL, target string) (net.Conn, error) {
	var auth *proxy.Auth
	if u := proxyURL.User; u != nil {
		pass, _ := u.Password()
		auth = &proxy.Auth{User: u.Username(), Password: pass}
	}
	d, err := proxy.SOCKS5("tcp", proxyAddress(proxyURL), auth, forward{c: c})
	if err != nil {
		return nil, &HandshakeError{Err: err}
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, &HandshakeError{Err: errors.New("SOCKS5 dialer has no DialContext")}
	}
	conn, err := cd.DialContext(ctx, "tcp", target)
	if te, ok := errors.AsType[*tcpError](err); ok {
		return nil, te.err
	}
	if err != nil {
		return nil, &HandshakeError{Err: err}
	}
	return conn, nil
}

// forward is how x/net/proxy reaches the SOCKS proxy: through Config's dialer and timeout.
type forward struct{ c *Config }

func (f forward) Dial(network, address string) (net.Conn, error) {
	return f.DialContext(context.Background(), network, address)
}

func (f forward) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	conn, err := f.c.direct(ctx, address, nil)
	if err != nil {
		return nil, &tcpError{err: err}
	}
	return conn, nil
}

// proxyAddress is the proxy's host:port, with its scheme's default port.
func proxyAddress(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := "80"
	switch u.Scheme {
	case "https":
		port = "443"
	case "socks5", "socks5h":
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port)
}
