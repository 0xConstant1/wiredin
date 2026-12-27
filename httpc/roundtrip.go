package httpc

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/0xConstant1/wiredin"
)

// RoundTripper returns an http.RoundTripper that sends each request through Do, so that
// &http.Client{Transport: c.RoundTripper()} speaks as the profile's client on the whole
// wire. It maps an *http.Request to a Request this way:
//
//   - An empty Method is GET.
//   - Header has no order, so its keys go in the order the profile's H1 and then H2
//     templates name them, then the rest sorted by name, each key's values in order. The
//     templates then place them as for Do, and Do's validation applies.
//   - Host, when it differs from URL.Host, is sent as a Host field, which the template
//     places as a caller's. As in net/http, Header's Host, Content-Length,
//     Transfer-Encoding and Trailer keys are ignored.
//   - Body goes out on the first attempt. A resend, or http.Client following a 307 or 308,
//     reopens it with GetBody; without GetBody it is never sent twice.
//   - ContentLength above 0 is the length. 0 with a Body other than http.NoBody is
//     unknown, sent chunked over HTTP/1.1; net/http would first probe the body for EOF.
//     TransferEncoding may only be chunked, which also makes the length unknown.
//   - Close adds Connection: close, so an HTTP/1 connection is not reused. HTTP/2 drops
//     the field, as RFC 9113 requires, and the connection stays pooled.
//   - The context is the request's. The deprecated Cancel channel is not watched.
//   - Request trailers fail, since Request cannot carry them.
//
// The proxy is WithProxy's. http.ProxyFromEnvironment is not consulted unless the caller
// passes its result to WithProxy. http.Transport's own settings, such as
// DisableKeepAlives, MaxIdleConnsPerHost or TLSClientConfig, have no counterpart here: the
// profile and the Client's options decide those. A request with Expect: 100-continue waits as
// the profile's HTTPStack.Expect says, and httptrace hooks do not fire.
//
// The response's Header is canonicalized as net/http does, HTTP/2's lowercase names
// included. ContentLength comes from Content-Length, else -1. Trailer is filled once Body
// returns io.EOF. Without WithDecompression the caller decodes the body, whatever
// Accept-Encoding the template sends.
//
// Errors are Do's *RequestError, which http.Client wraps in *url.Error; errors.Is and
// errors.As reach the cause through both. The RoundTripper closes the request's Body on
// every path. Its CloseIdleConnections, which http.Client.CloseIdleConnections calls, is
// CloseIdle.
func (c *Client) RoundTripper() http.RoundTripper {
	rank := make(map[string]int)
	h1 := c.profile.HTTP.H1
	templates := []wiredin.HeaderTemplate{h1.Headers, h1.BodyHeaders}
	if h2 := c.profile.HTTP.H2; h2 != nil {
		templates = append(templates, h2.Headers, h2.BodyHeaders)
	}
	for _, t := range templates {
		for _, tf := range t {
			name := strings.ToLower(tf.Name)
			if _, ok := rank[name]; !ok && name != "" {
				rank[name] = len(rank)
			}
		}
	}
	return &roundTripper{c: c, rank: rank}
}

// roundTripper adapts a Client to net/http.
type roundTripper struct {
	c *Client
	// rank is each lowercase name's place among the names the templates give.
	rank map[string]int
}

var _ http.RoundTripper = (*roundTripper)(nil)

// _ignoredHeaders are the keys net/http's own transport takes from Request fields instead.
var _ignoredHeaders = map[string]bool{
	"Host":              true,
	"Content-Length":    true,
	"Transfer-Encoding": true,
	"Trailer":           true,
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	body := &requestBody{rc: req.Body, getBody: req.GetBody}
	defer body.closeUnopened()
	r, err := rt.request(req, body)
	if err != nil {
		return nil, &RequestError{Err: fmt.Errorf("invalid request: %w", err)}
	}
	resp, err := rt.c.Do(req.Context(), r)
	if err != nil {
		return nil, err
	}
	return newHTTPResponse(req, resp), nil
}

// CloseIdleConnections closes the Client's idle connections.
func (rt *roundTripper) CloseIdleConnections() { rt.c.CloseIdle() }

func (rt *roundTripper) request(req *http.Request, body *requestBody) (*Request, error) {
	if req.URL == nil {
		return nil, errors.New("request has no URL")
	}
	if len(req.Trailer) > 0 {
		return nil, errors.New("request trailers cannot be sent")
	}
	if req.Host != "" && req.Host != req.URL.Host && !httpguts.ValidHostHeader(req.Host) {
		return nil, fmt.Errorf("Host %q is not a valid host", req.Host)
	}
	n, err := outgoingLength(req)
	if err != nil {
		return nil, err
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	r := &Request{Method: method, URL: req.URL, Header: rt.fields(req), ContentLength: n}
	if n != 0 {
		r.Body = body.open
	}
	return r, nil
}

// outgoingLength is the request body's length as net/http reads the Request: 0 without a
// body, -1 when unknown.
func outgoingLength(req *http.Request) (int64, error) {
	chunked := false
	switch te := req.TransferEncoding; {
	case len(te) == 0:
	case len(te) == 1 && te[0] == "chunked":
		chunked = true
	default:
		return 0, fmt.Errorf("TransferEncoding %q is not just chunked", te)
	}
	switch {
	case req.Body == nil:
		if req.ContentLength != 0 {
			return 0, fmt.Errorf("ContentLength %d with no Body", req.ContentLength)
		}
		return 0, nil
	case req.Body == http.NoBody:
		return 0, nil
	case chunked || req.ContentLength <= 0:
		return -1, nil
	}
	return req.ContentLength, nil
}

// fields lists the request's header fields in the order RoundTripper describes.
func (rt *roundTripper) fields(req *http.Request) []Field {
	h := make(http.Header, len(req.Header)+2)
	for k, vv := range req.Header {
		if !_ignoredHeaders[http.CanonicalHeaderKey(k)] {
			h[k] = vv
		}
	}
	if req.Host != "" && req.Host != req.URL.Host {
		h["Host"] = []string{req.Host}
	}
	if req.Close && !httpguts.HeaderValuesContainsToken(h["Connection"], "close") {
		h["Connection"] = append(slices.Clip(h["Connection"]), "close")
	}

	type key struct {
		name string
		rank int
	}
	keys := make([]key, 0, len(h))
	n := 0
	for k, vv := range h {
		r, ok := rt.rank[strings.ToLower(k)]
		if !ok {
			r = len(rt.rank)
		}
		keys = append(keys, key{name: k, rank: r})
		n += len(vv)
	}
	slices.SortFunc(keys, func(a, b key) int {
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		return strings.Compare(a.name, b.name)
	})
	fields := make([]Field, 0, n)
	for _, k := range keys {
		for _, v := range h[k.name] {
			fields = append(fields, Field{Name: k.name, Value: v})
		}
	}
	return fields
}

// requestBody is an http.Request's body as a BodyFunc: Body on the first call, GetBody's
// after it. Do calls it from its own goroutine only.
type requestBody struct {
	rc      io.ReadCloser
	getBody func() (io.ReadCloser, error)
	opened  bool
}

func (b *requestBody) open() (io.ReadCloser, error) {
	if !b.opened {
		b.opened = true
		return b.rc, nil
	}
	if b.getBody == nil {
		return nil, ErrBodyNotReplayable
	}
	return b.getBody()
}

// closeUnopened closes Body when Do never took it; Do closes every body it opens.
func (b *requestBody) closeUnopened() {
	if !b.opened && b.rc != nil {
		b.rc.Close()
	}
}

func newHTTPResponse(req *http.Request, r *Response) *http.Response {
	h := make(http.Header, len(r.Header))
	for _, f := range r.Header {
		h.Add(f.Name, f.Value)
	}
	resp := &http.Response{
		Status:       statusText(r),
		StatusCode:   r.StatusCode,
		Header:       h,
		Request:      req,
		TLS:          r.TLS,
		Uncompressed: r.Uncompressed,
	}
	chunked := false
	switch r.Proto {
	case ProtoHTTP10:
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.0", 1, 0
	case ProtoHTTP11:
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
	case ProtoH2:
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/2.0", 2, 0
	}
	if r.Proto != ProtoH2 {
		conn := h["Connection"]
		resp.Close = httpguts.HeaderValuesContainsToken(conn, "close") ||
			r.Proto == ProtoHTTP10 && !httpguts.HeaderValuesContainsToken(conn, "keep-alive")
		chunked = httpguts.HeaderValuesContainsToken(h["Transfer-Encoding"], "chunked")
	}
	resp.Trailer = declaredTrailer(h)
	if chunked {
		// net/http moves these out of Header; Content-Length is meaningless beside chunked.
		resp.TransferEncoding = []string{"chunked"}
		delete(h, "Transfer-Encoding")
		delete(h, "Content-Length")
		delete(h, "Trailer")
	}
	resp.ContentLength = responseLength(req.Method, r.StatusCode, h, chunked)
	b := &responseBody{rc: r.Body, from: r, to: resp}
	resp.Body = b
	if w, ok := r.Body.(io.Writer); ok {
		resp.Body = struct {
			*responseBody
			io.Writer
		}{b, w}
	}
	return resp
}

// statusText is the status as net/http's Response.Status gives it, such as "200 OK".
func statusText(r *Response) string {
	reason := r.Reason
	if reason == "" {
		reason = http.StatusText(r.StatusCode)
	}
	return strings.TrimSuffix(strconv.Itoa(r.StatusCode)+" "+reason, " ")
}

// responseLength is the body's length as net/http reports it: the Content-Length when the
// response has one, 0 when the status allows no body, and -1 otherwise.
func responseLength(method string, code int, h http.Header, chunked bool) int64 {
	switch {
	case method == http.MethodHead:
	case code/100 == 1, code == http.StatusNoContent, code == http.StatusNotModified:
		return 0
	case chunked:
		return -1
	}
	vv := h["Content-Length"]
	if len(vv) == 0 {
		return -1
	}
	v := strings.TrimSpace(vv[0])
	for _, w := range vv[1:] {
		if strings.TrimSpace(w) != v {
			return -1
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || !isDigits(v) {
		return -1
	}
	return n
}

// declaredTrailer returns the keys the Trailer field announces, with no values yet.
func declaredTrailer(h http.Header) http.Header {
	var t http.Header
	for _, v := range h["Trailer"] {
		for name := range strings.SplitSeq(v, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if t == nil {
				t = make(http.Header)
			}
			t[http.CanonicalHeaderKey(name)] = nil
		}
	}
	return t
}

// responseBody fills the http.Response's Trailer once the body reaches EOF.
type responseBody struct {
	rc   io.ReadCloser
	from *Response
	to   *http.Response
}

var _ io.ReadCloser = (*responseBody)(nil)

func (b *responseBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if errors.Is(err, io.EOF) && len(b.from.Trailer) > 0 {
		t := make(http.Header, len(b.from.Trailer))
		for _, f := range b.from.Trailer {
			t.Add(f.Name, f.Value)
		}
		if b.to.Trailer == nil {
			b.to.Trailer = make(http.Header, len(t))
		}
		for k, vv := range t {
			b.to.Trailer[k] = vv
		}
	}
	return n, err
}

func (b *responseBody) Close() error { return b.rc.Close() }
