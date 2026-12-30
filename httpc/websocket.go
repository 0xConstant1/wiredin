package httpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/h1"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
	"github.com/0xConstant1/wiredin/httpc/internal/ws"
)

const (
	// _acceptGUID is what a server hashes the key with (RFC 6455 1.3).
	_acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	// _maxRefusal is how much of the body of a refusal is kept.
	_maxRefusal = 64 << 10
)

type (
	// MessageType is what a WebSocket message holds.
	MessageType = ws.MessageType
	// CloseCode is why a WebSocket closes (RFC 6455 7.4).
	CloseCode = ws.CloseCode
	// CloseError is the server's Close, which WebSocket.Read returns.
	CloseError = ws.CloseError
	// WebSocketFaultError is the server breaking a rule of the WebSocket protocol.
	WebSocketFaultError = ws.FaultError
)

// The kinds of message.
const (
	MessageText   = ws.Text // UTF-8 text
	MessageBinary = ws.Binary
)

// The close codes of RFC 6455 7.4.1.
const (
	CloseNormal          = ws.CloseNormal
	CloseGoingAway       = ws.CloseGoingAway
	CloseProtocolError   = ws.CloseProtocolError
	CloseUnsupportedData = ws.CloseUnsupportedData
	CloseNoStatus        = ws.CloseNoStatus // a Close without a code
	CloseInvalidPayload  = ws.CloseInvalidPayload
	ClosePolicyViolation = ws.ClosePolicyViolation
	CloseTooBig          = ws.CloseTooBig
	CloseInternalError   = ws.CloseInternalError
)

var (
	// ErrWebSocketClosed is what a WebSocket returns once the caller closed it.
	ErrWebSocketClosed = ws.ErrClosed
	// ErrMessageTooBig is a message above WebSocket.SetReadLimit's.
	ErrMessageTooBig = ws.ErrTooBig
)

// WebSocketRefusedError is a server's answer that did not open the WebSocket.
type WebSocketRefusedError struct {
	Reason string
	// Response is the answer. Its Body holds at most the first 64 KiB and needs no Close.
	Response *Response
}

func (e *WebSocketRefusedError) Error() string { return "websocket refused: " + e.Reason }

// WebSocket is an open WebSocket. The caller must Close or CloseNow it, also after an error.
// Its methods may be called at once from several goroutines.
//
// A goroutine reads the connection. It answers Pings, and hands over messages one at a time, so
// it stops reading, and answering, while a message waits for Read.
type WebSocket struct {
	c        *ws.Conn
	resp     *Response
	protocol string
}

// DialWebSocket opens a WebSocket as the profile's client does, with the headers and on the
// connection that Profile.HTTP.WebSocket says. req needs a ws or wss URL, and no Body; its
// Method is empty or GET. The headers that make the handshake are the client's to write. The
// caller may send Origin, which is otherwise the URL's own in a browser's profile,
// Sec-WebSocket-Protocol to offer subprotocols, and Sec-WebSocket-Extensions to offer
// permessage-deflate or not. ctx bounds the opening alone.
//
// Every error is a *RequestError. One that wraps a *WebSocketRefusedError has the server's
// answer. Nothing is sent again, but for the redirects the client follows
// (WebSocketStack.Redirects).
func (c *Client) DialWebSocket(ctx context.Context, req *Request) (*WebSocket, error) {
	s := c.profile.HTTP.WebSocket
	if s == nil {
		return nil, &RequestError{Err: fmt.Errorf("profile %q has no WebSocket client", c.profile.Name)}
	}
	o := &opening{s: s}
	for {
		w, err := c.openWebSocket(ctx, req, o)
		if err == nil || o.redirects == s.Redirects {
			return w, err
		}
		next := redirect(req, err)
		if next == nil {
			return nil, err
		}
		if !sameOrigin(req.URL, next.URL) {
			o.origin.Value = ""
		}
		req = next
		o.redirects++
	}
}

// openWebSocket opens the WebSocket at req's URL, which o's redirects led to.
func (c *Client) openWebSocket(ctx context.Context, req *Request, o *opening) (*WebSocket, error) {
	rt, wreq, err := c.prepareWebSocket(req)
	if err != nil {
		return nil, &RequestError{Err: fmt.Errorf("invalid request: %w", err)}
	}
	o.req = &wreq
	if o.redirects == 0 {
		o.origin = wiredin.HeaderField{Name: "Origin", Value: originOf(&wreq)}
	}
	cn, rerr := c.webSocketStream(ctx, rt)
	if rerr != nil {
		return nil, rerr
	}
	if cn != nil {
		return c.openH2(ctx, cn, o)
	}
	return c.openH1(ctx, rt, o)
}

// redirect returns req as it goes on to where the refusal in err sends it, or nil when that is no
// redirect to another WebSocket. Another origin gets no Origin, as from Safari, nor Authorization;
// another host, or one without TLS after one with it, no Cookie either.
func redirect(req *Request, err error) *Request {
	var refused *WebSocketRefusedError
	if !errors.As(err, &refused) {
		return nil
	}
	switch refused.Response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil
	}
	location := joined(refused.Response.Header, "Location")
	if location == "" {
		return nil
	}
	u, err := req.URL.Parse(location)
	if err != nil {
		return nil
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil // Safari does not take http for ws
	}
	next := *req
	next.URL = u
	if sameOrigin(u, req.URL) {
		return &next
	}
	sameHost := strings.EqualFold(u.Hostname(), req.URL.Hostname())
	if !sameHost {
		next.Addrs = nil // the first host's
	}
	keepCookie := sameHost && (u.Scheme == "wss" || req.URL.Scheme == "ws")
	next.Header = slices.DeleteFunc(slices.Clone(req.Header), func(f Field) bool {
		switch strings.ToLower(f.Name) {
		case "authorization", "host", "origin":
			return true
		case "cookie":
			return !keepCookie
		}
		return false
	})
	return &next
}

// sameOrigin reports whether two WebSocket URLs have one scheme, host and port.
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		switch {
		case u.Port() != "":
			return u.Port()
		case u.Scheme == "wss":
			return "443"
		}
		return "80"
	}
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// prepareWebSocket is prepare for a WebSocket's opening request.
func (c *Client) prepareWebSocket(req *Request) (route, wire.Request, error) {
	switch {
	case req == nil || req.URL == nil:
		return route{}, wire.Request{}, errors.New("request has no URL")
	case req.Method != "" && req.Method != http.MethodGet:
		return route{}, wire.Request{}, fmt.Errorf("method %q does not open a websocket", req.Method)
	case req.Body != nil:
		return route{}, wire.Request{}, errors.New("a websocket's request has no Body")
	}
	for _, f := range req.Header {
		switch strings.ToLower(f.Name) {
		case "connection", "upgrade", "sec-websocket-key", "sec-websocket-version",
			"content-length", "transfer-encoding":
			return route{}, wire.Request{}, fmt.Errorf("header %s is the client's to write", f.Name)
		}
	}
	u := *req.URL
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return route{}, wire.Request{}, fmt.Errorf("URL scheme %q is not ws or wss", u.Scheme)
	}
	get := *req
	get.Method, get.URL = http.MethodGet, &u
	return c.prepare(&get)
}

// opening is a WebSocket's opening request and what its answer is checked against.
type opening struct {
	s         *wiredin.WebSocketStack
	req       *wire.Request
	origin    wiredin.HeaderField // of the first request; no value after a redirect to another
	redirects int                 // how many led to req
}

// headers is the template of the request over HTTP/1.1.
func (o *opening) headers() wiredin.HeaderTemplate {
	switch {
	case o.redirects > 0 && o.req.Scheme == "http" && len(o.s.PlainRedirectHeaders) > 0:
		return o.s.PlainRedirectHeaders
	case o.redirects > 0 && len(o.s.RedirectHeaders) > 0:
		return o.s.RedirectHeaders
	}
	return o.s.Headers
}

// originOf is the origin of req's URL.
func originOf(req *wire.Request) string {
	port := ":80"
	if req.Scheme == "https" {
		port = ":443"
	}
	return req.Scheme + "://" + strings.TrimSuffix(strings.ToLower(req.Authority), port)
}

// computed adds the origin to fields where t has a place for it.
func (o *opening) computed(
	t wiredin.HeaderTemplate, fields ...wiredin.HeaderField,
) []wiredin.HeaderField {
	if o.origin.Value != "" && slices.ContainsFunc(t, func(f wiredin.TemplateField) bool {
		return f.Kind == wiredin.FieldComputed && strings.EqualFold(f.Name, "origin")
	}) {
		fields = append(fields, o.origin)
	}
	return fields
}

// webSocketStream returns an HTTP/2 connection with a stream reserved for a WebSocket, or nil
// when it gets a connection of its own.
func (c *Client) webSocketStream(ctx context.Context, rt route) (*conn2, *RequestError) {
	s := c.profile.HTTP.WebSocket.H2
	if s == nil || c.profile.HTTP.H2 == nil || rt.scheme != "https" {
		return nil, nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, &RequestError{Err: ErrClosed}
	}
	p := c.pools[rt.key]
	if p == nil {
		c.mu.Unlock()
		return nil, nil
	}
	for _, cn := range p.h2 {
		if cn.c.Tunnels() && cn.c.Reserve() {
			cn.streams++
			cn.active++
			c.mu.Unlock()
			return cn, nil
		}
	}
	again := s.Remembers && p.tunnels && !p.refused
	c.mu.Unlock()
	if !again {
		return nil, nil
	}
	l, rerr := c.acquire(ctx, rt, http.MethodGet, 0, false)
	switch {
	case rerr != nil:
		return nil, rerr
	case l.h2 == nil:
		c.park(rt.key, l.h1)
		return nil, nil
	case l.h2.c.AwaitTunnels(ctx):
		return l.h2, nil
	}
	l.h2.c.Release()
	c.streamDone(l.h2)
	return nil, nil
}

// openH2 opens a WebSocket on the stream reserved on cn (RFC 8441).
func (c *Client) openH2(ctx context.Context, cn *conn2, o *opening) (*WebSocket, error) {
	t := o.s.H2
	o.req.Method = http.MethodConnect
	o.req.Tunnel = &wire.Tunnel{
		Headers: t.Headers,
		Computed: o.computed(t.Headers,
			wiredin.HeaderField{Name: "sec-websocket-version", Value: "13"}),
		Protocol:  "websocket",
		Priority:  t.Priority,
		DataMax:   t.DataMax,
		EndStream: t.EndStream,
		Resets:    t.Resets,
	}
	c.mu.Lock()
	reused := cn.streams > 1
	c.mu.Unlock()
	done := func(err error) {
		c.streamFailed(cn, err)
		c.streamDone(cn)
	}
	wr, err := cn.c.RoundTrip(ctx, o.req)
	if err != nil {
		done(err)
		return nil, &RequestError{
			Phase: roundTripPhase(err), Proto: ProtoH2, Reused: reused, Err: err,
		}
	}
	rw, ok := wr.Body.(wire.Conn)
	if !ok {
		return nil, c.refused(newResponse(wr, cn.tls, reused, done), reused,
			fmt.Sprintf("status %d", wr.StatusCode))
	}
	resp := newResponse(wr, cn.tls, reused, nil)
	st := &stream{Conn: rw, done: done}
	if t.FaultEndsConn {
		st.fault = func() { cn.c.Close() }
	}
	return c.accept(st, resp, reused, o)
}

// opens lets the WebSockets of one queue open one at a time.
type opens struct {
	sem   chan struct{} // held by the one that is opening
	users int           // who holds or waits for sem; the client's lock guards it
}

// queue waits until no other WebSocket of rt's queue is opening, and returns what lets the next
// one start.
func (c *Client) queue(ctx context.Context, rt route) (next func(), rerr *RequestError) {
	s := c.profile.HTTP.WebSocket
	if s.Queue == wiredin.QueueNone {
		return func() {}, nil
	}
	k := poolKey{addr: rt.addr, proxy: rt.key.proxy, addrs: rt.key.addrs}
	if s.Queue == wiredin.QueueHost {
		k.addr = rt.host
	}
	c.mu.Lock()
	q := c.opening[k]
	if q == nil {
		q = &opens{sem: make(chan struct{}, 1)}
		if c.opening == nil {
			c.opening = make(map[poolKey]*opens)
		}
		c.opening[k] = q
	}
	q.users++
	c.mu.Unlock()
	leave := func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if q.users--; q.users == 0 {
			delete(c.opening, k)
		}
	}
	select {
	case q.sem <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, &RequestError{Err: ctx.Err()}
	}
	release := func() {
		<-q.sem
		leave()
	}
	return func() {
		if s.QueueDelay > 0 {
			time.AfterFunc(s.QueueDelay, release)
			return
		}
		release()
	}, nil
}

// openH1 opens a WebSocket on a new connection.
func (c *Client) openH1(ctx context.Context, rt route, o *opening) (*WebSocket, error) {
	next, rerr := c.queue(ctx, rt)
	if rerr != nil {
		return nil, rerr
	}
	defer next()
	offer := wiredin.RefusalH1Only
	if o.s.NoALPN {
		offer = wiredin.RefusalNoALPN
	}
	p := c.profile
	if o.s.NoCertCompression {
		p.Spec = withoutCertCompression(p.Spec)
	}
	nc, st, rerr := c.connect(ctx, rt, p, offer)
	if rerr != nil {
		return nil, rerr
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		nc.Close()
		return nil, &RequestError{Err: ErrClosed}
	}

	var nonce [16]byte
	_, _ = rand.Read(nonce[:]) // never fails
	key := base64.StdEncoding.EncodeToString(nonce[:])
	o.req.Tunnel = &wire.Tunnel{
		Headers: o.headers(),
		Computed: o.computed(o.headers(),
			wiredin.HeaderField{Name: "Upgrade", Value: "websocket"},
			wiredin.HeaderField{Name: "Connection", Value: "Upgrade"},
			wiredin.HeaderField{Name: "Sec-WebSocket-Key", Value: key},
			wiredin.HeaderField{Name: "Sec-WebSocket-Version", Value: "13"}),
	}
	wr, err := h1.New(nc, c.profile.HTTP.H1).RoundTrip(ctx, o.req, func(cn *h1.Conn) { cn.Close() })
	if err != nil {
		return nil, &RequestError{Phase: roundTripPhase(err), Proto: c.h1Proto(), Err: err}
	}
	resp := newResponse(wr, st, false, nil)
	rw, ok := wr.Body.(wire.Conn)
	sum := sha1.Sum([]byte(key + _acceptGUID))
	reason := ""
	switch {
	case !ok:
		reason = fmt.Sprintf("status %d", wr.StatusCode)
	case !strings.EqualFold(joined(wr.Header, "Upgrade"), "websocket"):
		reason = "no Upgrade: websocket"
	case !layout.HasToken(wr.Header, "Connection", "Upgrade"):
		reason = "no Connection: Upgrade"
	case joined(wr.Header, "Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]):
		reason = "wrong Sec-WebSocket-Accept"
	}
	if reason != "" {
		if ok {
			rw.Close()
			resp.Body = http.NoBody
		}
		return nil, c.refused(resp, false, reason)
	}
	return c.accept(rw, resp, false, o)
}

// accept checks what the server chose and starts the WebSocket.
func (c *Client) accept(
	rw wire.Conn, resp *Response, reused bool, o *opening,
) (*WebSocket, error) {
	resp.Body = http.NoBody
	refuse := func(reason string) error {
		rw.Close()
		return c.refused(resp, reused, reason)
	}
	t := o.headers()
	if resp.Proto == ProtoH2 {
		t = o.s.H2.Headers
	}
	sent := layout.Merge(nil, layout.ForScheme(t, o.req.Scheme), o.req.Header, nil)
	protocol := joined(resp.Header, "Sec-WebSocket-Protocol")
	if protocol != "" && !slices.ContainsFunc(
		strings.Split(joined(sent, "Sec-WebSocket-Protocol"), ","),
		func(p string) bool { return strings.Trim(p, " \t") == protocol },
	) {
		return nil, refuse(fmt.Sprintf("subprotocol %q was not offered", protocol))
	}
	d, err := ws.ParseDeflate(joined(sent, "Sec-WebSocket-Extensions"),
		joined(resp.Header, "Sec-WebSocket-Extensions"))
	if err != nil {
		return nil, refuse(err.Error())
	}
	conn, err := ws.New(rw, *o.s, d)
	if err != nil {
		return nil, refuse(err.Error())
	}
	return &WebSocket{c: conn, resp: resp, protocol: protocol}, nil
}

// refused reads what the server said instead of opening the WebSocket and ends its connection.
func (c *Client) refused(resp *Response, reused bool, reason string) error {
	if c.decompress {
		decodeResponse(http.MethodGet, resp)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, _maxRefusal)) // what came is worth having
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return &RequestError{
		Phase: PhaseRead, Proto: resp.Proto, Reused: reused,
		Err: &WebSocketRefusedError{Reason: reason, Response: resp},
	}
}

// joined returns the values of h's fields of a name, joined by commas.
func joined(h []Field, name string) string {
	var vv []string
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			vv = append(vv, f.Value)
		}
	}
	return strings.Join(vv, ", ")
}

// withoutCertCompression returns spec without compress_certificate.
func withoutCertCompression(spec func() *wiredin.ClientHelloSpec) func() *wiredin.ClientHelloSpec {
	return func() *wiredin.ClientHelloSpec {
		s := spec()
		if s == nil {
			return nil
		}
		s.Extensions = slices.DeleteFunc(slices.Clone(s.Extensions), func(e wiredin.Extension) bool {
			_, ok := e.(*wiredin.CompressCertificateExtension)
			return ok
		})
		return s
	}
}

// stream is a WebSocket's HTTP/2 stream, whose end the pool counts.
type stream struct {
	wire.Conn
	once  sync.Once
	done  func(error)
	fault func() // ends the connection, or nil
}

var _ ws.Faulter = (*stream)(nil)

// Fault leaves it to Close to reset the stream, unless the whole connection ends.
func (s *stream) Fault() {
	if s.fault != nil {
		s.fault()
	}
}

func (s *stream) Close() error {
	err := s.Conn.Close()
	s.once.Do(func() { s.done(nil) })
	return err
}

// Read returns the next message. Once the server closed the WebSocket it returns a *CloseError,
// and after any other end why. Ending ctx ends the Read and not the WebSocket.
func (w *WebSocket) Read(ctx context.Context) (MessageType, []byte, error) { return w.c.Read(ctx) }

// Write sends a message. Ending ctx once part of it went out ends the WebSocket.
func (w *WebSocket) Write(ctx context.Context, t MessageType, p []byte) error {
	return w.c.Write(ctx, t, p)
}

// Ping sends a Ping of at most 125 octets. The server's Pong is not reported. A browser's page
// cannot send one.
func (w *WebSocket) Ping(ctx context.Context, p []byte) error { return w.c.Ping(ctx, p) }

// Close sends a Close with code and reason, at most 123 octets of it, or an empty one under
// CloseNoStatus, and waits for the server to answer and then to end the connection, for as long
// as the profile's client does or until ctx ends. It returns nil once both sides sent a Close,
// also when the server's came first. Messages not yet read are dropped, and the connection is
// closed whatever it returns.
func (w *WebSocket) Close(ctx context.Context, code CloseCode, reason string) error {
	return w.c.Close(ctx, code, reason)
}

// CloseNow ends the connection without a Close.
func (w *WebSocket) CloseNow() { w.c.CloseNow() }

// SetReadLimit has a message above n octets, once decompressed, end the WebSocket with
// ErrMessageTooBig. By default, and at 0, there is no limit. Set one for a server you do not
// trust, since a small message can decompress to a very large one.
func (w *WebSocket) SetReadLimit(n int64) { w.c.SetReadLimit(n) }

// Subprotocol returns the subprotocol the server chose, or "".
func (w *WebSocket) Subprotocol() string { return w.protocol }

// Response returns the server's answer that opened the WebSocket. Its Body is empty.
func (w *WebSocket) Response() *Response { return w.resp }
