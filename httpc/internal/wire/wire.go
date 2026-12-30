// Package wire holds the request and response heads and the errors that the HTTP/1 and
// HTTP/2 connections share with package httpc, which aliases the errors.
package wire

import (
	"io"

	"github.com/0xConstant1/wiredin"
)

// Proto is the protocol a response arrived over.
type Proto int

const (
	ProtoHTTP10 Proto = iota + 1
	ProtoHTTP11
	ProtoH2
)

// BodyFunc opens a request body, once per attempt. A one-shot body returns
// ErrBodyNotReplayable on its second call.
type BodyFunc func() (io.ReadCloser, error)

// Request is one request as a connection sends it.
type Request struct {
	Method    string
	Scheme    string
	Authority string // host[:port]: the Host field, or :authority
	Path      string // the request target: path and query
	// Header is the caller's fields in the caller's order and case.
	Header []wiredin.HeaderField
	Body   BodyFunc // nil sends none
	// ContentLength is the body's length; -1 is unknown, which HTTP/1.1 sends chunked.
	ContentLength int64
	// Traceparent is what a stack that traces its requests sends in the field of that name.
	Traceparent string
	// Expect is how a request with Expect: 100-continue and a body waits; nil never does.
	Expect *wiredin.ExpectPolicy
	// Tunnel is set on a request that opens a tunnel to another protocol (RFC 8441, or an
	// Upgrade over HTTP/1.1), which has no Body.
	Tunnel *Tunnel
}

// Tunnel is how a request that opens a tunnel differs from others.
type Tunnel struct {
	Headers  wiredin.HeaderTemplate // in place of the stack's
	Computed []wiredin.HeaderField  // values Headers can compute, beside the request's own
	// The rest is for HTTP/2 alone.
	Protocol  string              // the :protocol
	Priority  *wiredin.H2Priority // nil: the stack's
	DataMax   int                 // the most octets of a DATA frame; 0: the server's limit
	EndStream bool                // whether Conn.WriteLast ends the client's half
	Resets    bool                // ends the stream with RST_STREAM(NO_ERROR), whatever came
}

// Conn is the body of a response that opened a tunnel: a 101 (Switching Protocols), or a 2xx to
// a Request with a Tunnel over HTTP/2. Read, Write and Close may run at once.
type Conn interface {
	io.ReadWriteCloser
	// WriteLast is Write for the last octets, and says so where the protocol can.
	WriteLast(p []byte) (int, error)
	// WritePieces writes p cut into pieces of the given lengths and what is left: over HTTP/1.1
	// each on its own, over HTTP/2 each in its DATA frame and all at once. last is WriteLast's,
	// for a client with nothing more to wait for: Tunnel.Resets then ends the stream too.
	WritePieces(p []byte, cuts []int, last bool) error
}

// Response is one response as it arrived.
type Response struct {
	StatusCode int
	Reason     string // HTTP/1's reason phrase; "" over HTTP/2
	Proto      Proto
	Header     []wiredin.HeaderField // in wire order and case
	Body       io.ReadCloser
	Trailer    []wiredin.HeaderField // filled once Body returns io.EOF
}
