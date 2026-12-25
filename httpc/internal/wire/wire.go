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
	// Expect is how a request with Expect: 100-continue and a body waits; nil never does.
	Expect *wiredin.ExpectPolicy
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
