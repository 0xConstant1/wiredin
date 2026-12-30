package httpc

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// Field is a header field: its name in wire case, and its value.
type Field = wiredin.HeaderField

// Request is one HTTP request.
type Request struct {
	Method string
	URL    *url.URL // http or https, with a host; the fragment is not sent
	// Header is written in this order, except a header the stack pins, which goes at the
	// template's place; over HTTP/1 in this case too, unless H1.Case rewrites it. A Host
	// field sets the Host line, or :authority. A Content-Length or Transfer-Encoding
	// field must agree with ContentLength.
	Header []Field
	// Body opens the body, once per attempt; nil sends none. A retry calls it again, so
	// replay is the body's own decision: a one-shot stream returns ErrBodyNotReplayable on
	// its second call, and Do returns the first attempt's error.
	Body BodyFunc
	// ContentLength is the body's length: 0 without a Body, and -1 for unknown, which
	// HTTP/1.1 sends chunked and HTTP/1.0 cannot send.
	ContentLength int64
	Proxy         *url.URL     // http, https, socks5, socks5h; nil uses WithProxy's
	Addrs         []netip.Addr // the only addresses a new direct connection may use
}

// BodyFunc opens a request body, once per attempt.
type BodyFunc = wire.BodyFunc

// BytesBody returns a BodyFunc over a copy of b, which opens any number of times.
func BytesBody(b []byte) BodyFunc {
	b = bytes.Clone(b)
	return func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	}
}

// NewRequest returns a request with a BytesBody, or none when body is nil.
func NewRequest(method, rawURL string, header []Field, body []byte) (*Request, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("httpc: %w", err)
	}
	r := &Request{Method: method, URL: u, Header: header}
	if body != nil {
		r.Body = BytesBody(body)
		r.ContentLength = int64(len(body))
	}
	return r, nil
}

// Response is one HTTP response.
type Response struct {
	StatusCode int
	Reason     string // HTTP/1's reason phrase; "" over HTTP/2
	Proto      Proto
	Header     []Field // in wire order and case
	// Body must be read to EOF or closed. Its errors are *RequestError, except io.EOF. Close
	// may be called during a Read, which then fails with ErrBodyClosed.
	Body    io.ReadCloser
	Trailer []Field // filled once Body returns io.EOF
	TLS     *tls.ConnectionState
	// Uncompressed reports that WithDecompression decodes Body, and that Header lacks the
	// Content-Encoding and Content-Length the server sent.
	Uncompressed bool
}

// Proto is the protocol a response arrived over.
type Proto = wire.Proto

// The protocols a response can arrive over.
const (
	ProtoHTTP10 = wire.ProtoHTTP10
	ProtoHTTP11 = wire.ProtoHTTP11
	ProtoH2     = wire.ProtoH2
)

// route is where a request goes, and the pool its connections share.
type route struct {
	key    poolKey
	scheme string
	addr   string // host:port
	host   string // the TLS ServerName
	proxy  *url.URL
	addrs  []netip.Addr
}

// poolKey names the connections that can carry a request.
type poolKey struct {
	scheme, addr string
	proxy        string // "" when direct
	addrs        string // pinned addresses joined; "" when unpinned
}

// prepare checks req at the boundary, so that nothing below sends a request that is not
// well formed, and returns where it goes and what the connections send.
func (c *Client) prepare(req *Request) (route, wire.Request, error) {
	if req == nil {
		return route{}, wire.Request{}, errors.New("nil request")
	}
	if !isToken(req.Method) {
		return route{}, wire.Request{}, fmt.Errorf("method %q is not a token", req.Method)
	}
	rt, target, err := c.route(req)
	if err != nil {
		return route{}, wire.Request{}, err
	}
	for _, f := range req.Header {
		if !isToken(f.Name) {
			return route{}, wire.Request{}, fmt.Errorf("header name %q is not a token", f.Name)
		}
		if strings.ContainsAny(f.Value, "\r\n\x00") {
			return route{}, wire.Request{}, fmt.Errorf("header %s has CR, LF or NUL in its value",
				f.Name)
		}
	}
	if err := c.checkLength(req); err != nil {
		return route{}, wire.Request{}, err
	}
	var trace string
	if traces(&c.profile.HTTP) {
		trace = newTraceparent()
	}
	return rt, wire.Request{
		Traceparent:   trace,
		Method:        req.Method,
		Scheme:        rt.scheme,
		Authority:     req.URL.Host,
		Path:          target,
		Header:        layout.Spell(c.profile.HTTP.Spelling, req.Header),
		ContentLength: req.ContentLength,
	}, nil
}

// traces reports whether h computes a traceparent for its requests.
func traces(h *wiredin.HTTPStack) bool {
	computes := func(f wiredin.TemplateField) bool {
		return f.Kind == wiredin.FieldComputed && strings.EqualFold(f.Name, "traceparent")
	}
	return slices.ContainsFunc(h.H1.Headers, computes) ||
		slices.ContainsFunc(h.H1.BodyHeaders, computes) ||
		h.H2 != nil && (slices.ContainsFunc(h.H2.Headers, computes) ||
			slices.ContainsFunc(h.H2.BodyHeaders, computes))
}

// newTraceparent returns the traceparent of a new, unsampled trace, as .NET's Activity writes
// it.
func newTraceparent() string {
	var id [24]byte
	_, _ = rand.Read(id[:]) // never fails
	return fmt.Sprintf("00-%x-%x-00", id[:16], id[16:])
}

// route returns where req goes and its request target.
func (c *Client) route(req *Request) (route, string, error) {
	u := req.URL
	switch {
	case u == nil:
		return route{}, "", errors.New("request has no URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return route{}, "", fmt.Errorf("URL scheme %q is not http or https", u.Scheme)
	case u.Hostname() == "":
		return route{}, "", fmt.Errorf("URL %q has no host", u.Redacted())
	case hasCTLOrSpace(u.Host):
		return route{}, "", fmt.Errorf("URL host %q has a control character or space", u.Host)
	case u.Opaque != "":
		return route{}, "", fmt.Errorf("URL %q has an opaque path", u.Redacted())
	}
	target := u.EscapedPath()
	switch {
	case target == "":
		target = "/"
	case target[0] != '/':
		return route{}, "", fmt.Errorf("URL path %q does not start with /", target)
	}
	if u.ForceQuery || u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	if hasCTLOrSpace(target) {
		return route{}, "", fmt.Errorf("request target %q has a control character or space",
			target)
	}

	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	rt := route{
		scheme: u.Scheme,
		addr:   net.JoinHostPort(u.Hostname(), port),
		host:   u.Hostname(),
		proxy:  req.Proxy,
		addrs:  req.Addrs,
	}
	if rt.proxy == nil {
		rt.proxy = c.proxy
	}
	if rt.proxy != nil {
		if err := checkProxy(rt.proxy); err != nil {
			return route{}, "", err
		}
		if len(rt.addrs) > 0 {
			return route{}, "", errors.New("pinned Addrs cannot be used with a proxy")
		}
	}

	rt.key = poolKey{scheme: rt.scheme, addr: rt.addr}
	if rt.proxy != nil {
		rt.key.proxy = rt.proxy.String()
	}
	if len(rt.addrs) > 0 {
		var b strings.Builder
		for i, a := range rt.addrs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(a.String())
		}
		rt.key.addrs = b.String()
	}
	return rt, target, nil
}

func checkProxy(u *url.URL) error {
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return fmt.Errorf("proxy scheme %q is not http, https, socks5 or socks5h", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("proxy URL %q has no host", u.Redacted())
	}
	return nil
}

// checkLength makes the body, ContentLength and the caller's framing fields agree, since
// the connections write ContentLength's framing whatever the caller's fields say.
func (c *Client) checkLength(req *Request) error {
	n := req.ContentLength
	switch {
	case n < -1:
		return fmt.Errorf("ContentLength %d is below -1", n)
	case req.Body == nil && n != 0:
		return fmt.Errorf("ContentLength %d with no Body", n)
	case n == -1 && c.profile.HTTP.H1.Version == wiredin.H1Version10:
		return errors.New("HTTP/1.0 cannot send a body of unknown length (ContentLength -1)")
	}
	for _, f := range req.Header {
		switch {
		case strings.EqualFold(f.Name, "Content-Length"):
			v, err := strconv.ParseInt(f.Value, 10, 64)
			if err != nil || v != n || !isDigits(f.Value) {
				return fmt.Errorf("Content-Length %q disagrees with ContentLength %d", f.Value, n)
			}
		case strings.EqualFold(f.Name, "Transfer-Encoding"):
			if !strings.EqualFold(f.Value, "chunked") || n != -1 {
				return fmt.Errorf(
					"Transfer-Encoding %q disagrees with ContentLength %d: only chunked, "+
						"with ContentLength -1, is sent", f.Value, n)
			}
		}
	}
	return nil
}

// isToken reports whether s is an RFC 9110 token, as methods and field names must be.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isTokenByte(s[i]) {
			return false
		}
	}
	return true
}

func isTokenByte(b byte) bool {
	switch {
	case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

func isDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func hasCTLOrSpace(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] == 0x7f {
			return true
		}
	}
	return false
}
