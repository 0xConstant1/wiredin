package httpc

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"slices"
	"time"

	"github.com/0xConstant1/wiredin"
)

const _defaultDialTimeout = 30 * time.Second

// Dialer opens the TCP connections that TLS, or a proxy handshake, runs over.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

var _ Dialer = (*net.Dialer)(nil)

// Option configures a Client.
type Option interface {
	apply(*options)
}

type options struct {
	tls         *tls.Config
	tlsOpts     []wiredin.Option
	dialer      Dialer
	dialTimeout time.Duration
	proxy       *url.URL
	sessions    tls.ClientSessionCache
	decompress  bool
}

type tlsConfigOption struct{ c *tls.Config }

func (o tlsConfigOption) apply(opts *options) { opts.tls = o.c }

// WithTLSConfig sets what the profile leaves to the caller, such as RootCAs and
// InsecureSkipVerify, for the origin and for an https proxy. c is cloned; ServerName and
// ClientSessionCache are set per connection.
func WithTLSConfig(c *tls.Config) Option {
	if c != nil {
		c = c.Clone()
	}
	return tlsConfigOption{c: c}
}

type tlsOptionsOption []wiredin.Option

func (o tlsOptionsOption) apply(opts *options) { opts.tlsOpts = slices.Clone(o) }

// WithTLSOptions passes wiredin options, such as WithFragmentation, to every connection's
// UClient.
func WithTLSOptions(opts ...wiredin.Option) Option {
	return tlsOptionsOption(slices.Clone(opts))
}

type dialerOption struct{ d Dialer }

func (o dialerOption) apply(opts *options) { opts.dialer = o.d }

// WithDialer sets the dialer for TCP connections. The default is a net.Dialer with the
// profile's Conn.TCPKeepAlive.
func WithDialer(d Dialer) Option { return dialerOption{d: d} }

type dialTimeoutOption time.Duration

func (o dialTimeoutOption) apply(opts *options) { opts.dialTimeout = time.Duration(o) }

// WithDialTimeout bounds each TCP connect, 30 seconds by default; 0 sets no bound. The
// request's context bounds the rest.
func WithDialTimeout(d time.Duration) Option { return dialTimeoutOption(d) }

type proxyOption struct{ u *url.URL }

func (o proxyOption) apply(opts *options) { opts.proxy = o.u }

// WithProxy sends requests whose Request.Proxy is nil through u: http, https, socks5 or
// socks5h.
func WithProxy(u *url.URL) Option {
	if u != nil {
		c := *u
		u = &c
	}
	return proxyOption{u: u}
}

type sessionCacheOption struct{ c tls.ClientSessionCache }

func (o sessionCacheOption) apply(opts *options) { opts.sessions = o.c }

// WithSessionCache stores the client's TLS sessions in c. The default is a cache of the
// client's own; the profile's Stack.Resumption decides whether sessions resume.
func WithSessionCache(c tls.ClientSessionCache) Option { return sessionCacheOption{c: c} }

type decompressionOption struct{}

func (decompressionOption) apply(opts *options) { opts.decompress = true }

// WithDecompression has response bodies decode their Content-Encoding: gzip, deflate, br and
// zstd. What is sent stays the same, Accept-Encoding included. A decoded response has
// Uncompressed set and no Content-Encoding or Content-Length. One with another coding, or
// with part of a body (206), arrives as the server sent it.
//
// A small body can decode to a very large one; bound what you read from a server you do not
// trust.
func WithDecompression() Option { return decompressionOption{} }
