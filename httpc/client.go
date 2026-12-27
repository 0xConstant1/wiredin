// Package httpc sends HTTP requests as one wiredin profile's client does, on the whole wire:
// its TLS hello, its HTTP/1 heads and its HTTP/2 frames, as Profile.HTTP says.
//
// New makes a Client for a profile. Do sends a Request, whose headers keep their order and
// case, and RoundTripper adapts the Client to net/http. The profile adds the headers its
// client writes itself, User-Agent included, and a value the caller sends replaces the
// profile's. Response bodies come as the server sent them, unless WithDecompression has
// them decode Content-Encoding. DialWebSocket opens a WebSocket. There is no HTTP/3.
package httpc

import (
	"context"
	"crypto/tls"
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
	"github.com/0xConstant1/wiredin/httpc/internal/dial"
	"github.com/0xConstant1/wiredin/httpc/internal/h1"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	// _maxRefusedResends is what RetryPolicy.RefusedMax 0 means.
	_maxRefusedResends = 5
	// _sessionCacheSize is the number of TLS sessions a Client keeps by default.
	_sessionCacheSize = 64
)

// Client sends requests as one profile's client does. Its session cache, pools and
// refusal latches belong to that profile alone. It is safe for concurrent use.
type Client struct {
	profile  wiredin.Profile // HTTP is the client's own copy
	offersH2 bool            // the profile's hello offers h2 in ALPN
	dial     dial.Config
	tls      *tls.Config // nil: the zero config
	tlsOpts  []wiredin.Option
	sessions tls.ClientSessionCache
	proxy    *url.URL
	// decompress has responses decode their Content-Encoding.
	decompress bool

	mu    sync.Mutex
	pools map[poolKey]*pool
	// opening is which WebSockets are opening, by WebSocketStack.Queue; nil until one does.
	opening map[poolKey]*opens
	closed  bool
	seq     uint64 // connections opened; each connection takes the next number
	// sweptAt is when a request last checked the pools (ConnPolicy.IdleCheckEvery).
	sweptAt time.Time
}

// New returns a client that speaks as p does. It checks p.HTTP, and refuses a profile
// whose hello offers h2 without an HTTP/2 stack, since stripping h2 from the hello would
// change the fingerprint the profile exists to match. It starts nothing.
func New(p wiredin.Profile, opts ...Option) (*Client, error) {
	if err := p.HTTP.Validate(); err != nil {
		return nil, fmt.Errorf("httpc: %w", err)
	}
	p.HTTP = p.HTTP.Clone()
	offers := offersH2(p)
	if offers && p.HTTP.H2 == nil {
		return nil, fmt.Errorf("httpc: profile %q offers h2 in its hello but has no HTTP/2 stack",
			p.Name)
	}
	o := options{dialTimeout: _defaultDialTimeout}
	for _, opt := range opts {
		opt.apply(&o)
	}
	if o.proxy != nil {
		if err := checkProxy(o.proxy); err != nil {
			return nil, fmt.Errorf("httpc: WithProxy: %w", err)
		}
	}
	sessions := o.sessions
	if sessions == nil {
		sessions = tls.NewLRUClientSessionCache(_sessionCacheSize)
	}
	if p.Stack.Resumption == wiredin.ResumeNever {
		sessions = nil
	}
	return &Client{
		profile:  p,
		offersH2: offers,
		dial: dial.Config{
			Dialer:  o.dialer,
			Timeout: o.dialTimeout,
			Profile: p,
			TLS:     o.tls,
		},
		tls:        o.tls,
		tlsOpts:    o.tlsOpts,
		sessions:   sessions,
		proxy:      o.proxy,
		pools:      make(map[poolKey]*pool),
		decompress: o.decompress,
	}, nil
}

func offersH2(p wiredin.Profile) bool {
	if p.Spec == nil {
		return false
	}
	spec := p.Spec()
	if spec == nil {
		return false
	}
	for _, e := range spec.Extensions {
		if a, ok := e.(*wiredin.ALPNExtension); ok && slices.Contains(a.Protocols, "h2") {
			return true
		}
	}
	return false
}

// Do sends req and returns the response head; the caller reads Body to EOF or closes it.
// Every error is a *RequestError.
//
// A request is resent, on any connection, when the server refused its HTTP/2 stream
// (REFUSED_STREAM) or left it unprocessed under GOAWAY, up to the profile's
// Conn.Retry.RefusedMax times. It is also resent, as the profile's Conn.Retry says per
// cause, when it failed before any response byte. Under Conn.Retry.MaxAttempts every resend
// shares that one budget. H2Stack.H1Required and ExpectPolicy.Retry417 resend outside any
// budget. A resend needs ctx live and Body, if any, to open again; when Body does not, Do
// returns what the first attempt did.
//
// A request with an Upgrade header and Connection: Upgrade goes over HTTP/1.1. When the server
// answers 101 (Switching Protocols), Body is also an io.Writer: it is the connection, which is
// the caller's until its Close, whatever becomes of ctx. See DialWebSocket for WebSockets.
func (c *Client) Do(ctx context.Context, req *Request) (*Response, error) {
	resp, err := c.do(ctx, req)
	if err == nil && c.decompress {
		decodeResponse(req.Method, resp)
	}
	return resp, err
}

func (c *Client) do(ctx context.Context, req *Request) (*Response, error) {
	rt, wreq, err := c.prepare(req)
	if err != nil {
		return nil, &RequestError{Err: fmt.Errorf("invalid request: %w", err)}
	}
	var (
		first *RequestError
		after uint64 // a resend takes only connections numbered above this
		sent  [_resendCauses]int
		only1 bool // over HTTP/1.1, for an Upgrade or after HTTP_1_1_REQUIRED
		retry = c.profile.HTTP.Conn.Retry

		unexpected *Response // the 417 that a resend answers
	)
	only1 = upgrades(req)
	wreq.Expect = c.profile.HTTP.Expect
	for attempts := 1; ; {
		b, err := openBody(req.Body)
		if err != nil {
			if unexpected != nil {
				return unexpected, nil
			}
			if first != nil {
				return nil, first
			}
			return nil, &RequestError{Err: fmt.Errorf("open request body: %w", err)}
		}
		if unexpected != nil {
			unexpected.Body.Close()
			unexpected = nil
		}
		w := wreq
		if b != nil {
			w.Body = b.open
		}
		resp, used, rerr := c.attempt(ctx, rt, &w, after, only1)
		b.closeUnopened()
		if rerr == nil {
			if !c.unexpected(req, wreq.Expect, resp) || ctx.Err() != nil {
				return resp, nil
			}
			unexpected, after = resp, used.seq
			once := *wreq.Expect
			once.Above, once.Retry417 = 0, false
			wreq.Expect = &once
			continue
		}
		if !only1 && c.fallsBack(rt.key, used, rerr) && ctx.Err() == nil {
			only1, first = true, rerr
			continue
		}
		cause, limit := c.resend(req, rerr)
		if cause == _resendNone {
			return nil, rerr
		}
		sent[cause]++
		again := ctx.Err() == nil && sent[cause] <= limit
		if retry.MaxAttempts > 0 {
			again = ctx.Err() == nil && attempts < retry.MaxAttempts
		}
		if cause == _resendRefused && used.h2 != nil {
			abort := !again && c.profile.HTTP.H2.GoAway.ErrorNoNotify
			if c.refusedStream(used.h2, abort) {
				after = used.seq
			}
		}
		if !again {
			return nil, rerr
		}
		if cause != _resendRefused && cause != _resendH2Reset {
			after = used.seq
		}
		if first == nil {
			first = rerr
		}
		attempts++
	}
}

// upgrades reports whether req asks to change the protocol, which HTTP/2 has no way to do.
func upgrades(req *Request) bool {
	return layout.HasToken(req.Header, "Connection", "upgrade") &&
		slices.ContainsFunc(req.Header, func(f Field) bool { return strings.EqualFold(f.Name, "Upgrade") })
}

// unexpected reports whether resp is a 417 (Expectation Failed) to an Expect header e had the
// client add to req, and e sends such a request again.
func (c *Client) unexpected(req *Request, e *wiredin.ExpectPolicy, resp *Response) bool {
	return e != nil && e.Retry417 && resp.StatusCode == http.StatusExpectationFailed &&
		resp.Proto == ProtoHTTP11 && req.Body != nil &&
		(req.ContentLength < 0 || req.ContentLength > e.Above) &&
		!slices.ContainsFunc(req.Header, func(f wiredin.HeaderField) bool {
			return strings.EqualFold(f.Name, "Expect")
		})
}

// fallsBack reports whether H2Stack.H1Required sends the request that failed with rerr again
// over HTTP/1.1, and does what it says to the connection and the origin.
func (c *Client) fallsBack(k poolKey, used usedConn, rerr *RequestError) bool {
	if used.h2 == nil || !needsH1(rerr.Err) {
		return false
	}
	switch c.profile.HTTP.H2.H1Required {
	case wiredin.H1FallbackNone:
		return false
	case wiredin.H1FallbackReused:
		if rerr.Reused {
			c.retire(used.h2, false)
		}
	case wiredin.H1FallbackOrigin:
		c.refuse(k, wiredin.RefusalH1Only, false)
		c.retire(used.h2, false)
	}
	return true
}

// needsH1 reports whether the server failed a stream with HTTP_1_1_REQUIRED.
func needsH1(err error) bool {
	if se, ok := errors.AsType[*StreamError](err); ok {
		return se.Remote && se.Code == ErrCodeHTTP11Required
	}
	ge, ok := errors.AsType[*GoAwayError](err)
	return ok && ge.Code == ErrCodeHTTP11Required
}

// resendCause is why a failed attempt may be sent again; each counts its own resends.
type resendCause int

const (
	_resendNone resendCause = iota
	// _resendRefused: the server never processed it, so any connection may carry it.
	_resendRefused
	// _resendH2Reset: the server reset the stream for another reason; any connection may
	// carry it.
	_resendH2Reset
	// _resendH1Stale to _resendH2New: a connection of that protocol, reused or on its first
	// request, failed before any response byte, so only a newer connection may carry it.
	_resendH1Stale
	_resendH2Stale
	_resendH1New
	_resendH2New
	// _resendConnError: we found an HTTP/2 connection error before the response head, so
	// only a newer connection may carry it.
	_resendConnError
	_resendCauses
)

// resend returns why rerr may be sent again, and how many resends that cause allows.
func (c *Client) resend(req *Request, rerr *RequestError) (resendCause, int) {
	err := rerr.Err
	retry := c.profile.HTTP.Conn.Retry
	refused := retry.RefusedMax
	switch {
	case retry.RefusedReusedOnly && !rerr.Reused:
		refused = 0
	case refused == 0:
		refused = _maxRefusedResends
	}
	if _, ok := errors.AsType[*GoAwayError](err); ok {
		return _resendRefused, refused
	}
	cause, r := failure(retry, rerr)
	switch {
	case cause == _resendRefused:
		return cause, refused
	case r.ReusedOnly && !rerr.Reused:
		return _resendNone, 0
	case !allows(r.Mode, req, err), r.EOFOnly && !errors.Is(err, io.EOF):
		return _resendNone, 0
	}
	return cause, max(r.Max, 1)
}

// failure returns the resend cause rerr falls under and what retry says about it.
func failure(retry wiredin.RetryPolicy, rerr *RequestError) (resendCause, wiredin.Resend) {
	if se, ok := errors.AsType[*StreamError](rerr.Err); ok {
		switch {
		case !se.Remote:
			return _resendNone, wiredin.Resend{}
		case se.Code == ErrCodeRefusedStream:
			return _resendRefused, wiredin.Resend{}
		case se.Code == ErrCodeCancel, se.Code == ErrCodeNo, se.Code == ErrCodeHTTP11Required:
			return _resendNone, wiredin.Resend{}
		}
		return _resendH2Reset, retry.H2Reset
	}
	if ce, ok := errors.AsType[*ConnError](rerr.Err); ok {
		if causes := retry.ConnErrorCauses; len(causes) > 0 && !slices.Contains(causes, ce.Cause) {
			return _resendNone, wiredin.Resend{}
		}
		return _resendConnError, retry.ConnError
	}
	isH2 := rerr.Proto == ProtoH2
	switch {
	case !errors.Is(rerr.Err, ErrConnClosed):
		return _resendNone, wiredin.Resend{}
	case isH2 && rerr.Reused:
		return _resendH2Stale, retry.H2Stale
	case isH2:
		return _resendH2New, retry.H2New
	case rerr.Reused:
		return _resendH1Stale, retry.H1Stale
	}
	return _resendH1New, retry.H1New
}

// allows reports whether mode resends req, which failed with err.
func allows(mode wiredin.RetryMode, req *Request, err error) bool {
	switch mode {
	case wiredin.RetryUnanswered:
		return true
	case wiredin.RetrySafe:
		_, unsent := errors.AsType[*wire.UnsentError](err)
		return unsent || safe(req.Method)
	case wiredin.RetryNoBody:
		return req.Body == nil
	}
	return false
}

// safe reports whether method is one Firefox calls safe (nsHttpRequestHead::IsSafeMethod).
func safe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace,
		"PROPFIND", "REPORT", "SEARCH":
		return true
	}
	return false
}

// usedConn is the connection an attempt used: its number, and itself when it speaks h2.
type usedConn struct {
	seq uint64
	h2  *conn2
}

// attempt sends req once over a connection numbered above after, an HTTP/1.1 one when only1
// is set, and returns the connection it used.
func (c *Client) attempt(
	ctx context.Context, rt route, req *wire.Request, after uint64, only1 bool,
) (*Response, usedConn, *RequestError) {
	l, rerr := c.acquire(ctx, rt, req.Method, after, only1)
	if rerr != nil {
		return nil, usedConn{}, rerr
	}
	if cn := l.h2; cn != nil {
		resp, err := cn.c.RoundTrip(ctx, req)
		if err != nil {
			if ce, ok := errors.AsType[*ConnError](err); ok && ce.Cause == wiredin.CausePreface {
				c.refuse(rt.key, c.profile.HTTP.H2.NoSettings, true)
			}
			c.streamFailed(cn, err)
			c.streamDone(cn)
			return nil, usedConn{seq: cn.seq, h2: cn}, &RequestError{
				Phase: roundTripPhase(err), Proto: ProtoH2, Reused: l.reused, Err: err,
			}
		}
		return newResponse(resp, cn.tls, l.reused, func(err error) {
				c.streamFailed(cn, err)
				c.streamDone(cn)
			}),
			usedConn{seq: cn.seq, h2: cn}, nil
	}
	cn := l.h1
	c.startRequest(cn)
	resp, err := cn.c.RoundTrip(ctx, req, func(*h1.Conn) { c.park(rt.key, cn) })
	if err != nil {
		cn.endRequest()
		return nil, usedConn{seq: cn.seq}, &RequestError{
			Phase: roundTripPhase(err), Proto: c.h1Proto(), Reused: l.reused, Err: err,
		}
	}
	return newResponse(resp, cn.tls, l.reused, nil), usedConn{seq: cn.seq}, nil
}

func (c *Client) h1Proto() Proto {
	if c.profile.HTTP.H1.Version == wiredin.H1Version10 {
		return ProtoHTTP10
	}
	return ProtoHTTP11
}

// CloseIdle closes the connections no request is using: parked HTTP/1 connections and
// HTTP/2 connections without open streams.
func (c *Client) CloseIdle() {
	c.mu.Lock()
	var (
		h1s []*conn1
		h2s []*conn2
	)
	for k, p := range c.pools {
		h1s = append(h1s, p.takeIdle()...)
		p.h2 = slices.DeleteFunc(p.h2, func(cn *conn2) bool {
			if cn.active > 0 {
				return false
			}
			h2s = append(h2s, cn)
			return true
		})
		c.tidy(k, p)
	}
	c.mu.Unlock()
	c.closeAll(h1s, h2s)
}

// Close closes every connection, those carrying requests included, and waits for their
// goroutines. Do then fails with ErrClosed. A response body still being read over HTTP/1
// keeps its connection until it ends, and so does a WebSocket or an upgrade on a connection of
// its own. Close is idempotent.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	var (
		h1s []*conn1
		h2s []*conn2
	)
	for _, p := range c.pools {
		h1s = append(h1s, p.takeIdle()...)
		h2s = append(h2s, p.h2...)
	}
	c.pools = nil
	c.mu.Unlock()
	c.closeAll(h1s, h2s)
	return nil
}

func (c *Client) closeAll(h1s []*conn1, h2s []*conn2) {
	for _, cn := range h1s {
		c.end(cn)
	}
	for _, cn := range h2s {
		cn.c.Close()
	}
}

// openedBody is one attempt's request body, opened before a connection is taken so that a
// body that cannot be sent again costs no connection.
type openedBody struct {
	rc     io.ReadCloser
	opened bool
}

func openBody(f BodyFunc) (*openedBody, error) {
	if f == nil {
		return nil, nil
	}
	rc, err := f()
	if err != nil {
		return nil, err
	}
	return &openedBody{rc: callerBody{rc}}, nil
}

// open hands the body to the connection, which closes it.
func (b *openedBody) open() (io.ReadCloser, error) {
	if b.opened {
		return nil, ErrBodyNotReplayable
	}
	b.opened = true
	return b.rc, nil
}

// closeUnopened closes the body when the attempt failed before a connection took it.
func (b *openedBody) closeUnopened() {
	if b != nil && !b.opened {
		b.rc.Close()
	}
}

// callerBody marks the caller's body failing, so the failure counts as PhaseWrite.
type callerBody struct{ io.ReadCloser }

func (b callerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = &bodyReadError{err: err}
	}
	return n, err
}

// body is a response body: it wraps its failures in *RequestError, fills the trailer at
// EOF, and tells the pool once when the stream ended.
type body struct {
	rc     io.ReadCloser
	wr     *wire.Response
	resp   *Response
	reused bool
	once   sync.Once
	// done takes what ended the stream, nil when nothing failed. It is nil over HTTP/1,
	// whose connection tells the pool itself.
	done func(error)
}

var _ io.ReadCloser = (*body)(nil)

func newResponse(
	wr *wire.Response, st *tls.ConnectionState, reused bool, done func(error),
) *Response {
	r := &Response{
		StatusCode: wr.StatusCode,
		Reason:     wr.Reason,
		Proto:      wr.Proto,
		Header:     wr.Header,
		TLS:        st,
	}
	b := &body{rc: wr.Body, wr: wr, resp: r, reused: reused, done: done}
	r.Body = b
	if rw, ok := wr.Body.(wire.Conn); ok {
		r.Body = &upgradedBody{body: b, conn: rw}
	}
	return r
}

// upgradedBody is the body of a 101 (Switching Protocols), which is the connection.
type upgradedBody struct {
	*body
	conn wire.Conn
}

var _ io.ReadWriteCloser = (*upgradedBody)(nil)

func (b *upgradedBody) Write(p []byte) (int, error) {
	n, err := b.conn.Write(p)
	if err != nil {
		err = &RequestError{Phase: PhaseWrite, Proto: b.resp.Proto, Reused: b.reused, Err: err}
	}
	return n, err
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	switch {
	case errors.Is(err, io.EOF):
		b.resp.Trailer = b.wr.Trailer
		b.end(nil)
	case err != nil:
		b.end(err)
		err = b.fail(err)
	}
	return n, err
}

func (b *body) fail(err error) error {
	return &RequestError{Phase: PhaseRead, Proto: b.resp.Proto, Reused: b.reused, Err: err}
}

// Close ends the body; before EOF it closes an HTTP/1 connection or resets an HTTP/2
// stream.
func (b *body) Close() error {
	err := b.rc.Close()
	b.end(nil)
	return err
}

func (b *body) end(err error) {
	if b.done != nil {
		b.once.Do(func() { b.done(err) })
	}
}
