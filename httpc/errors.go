package httpc

import (
	"errors"
	"net"
	"strings"

	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

var (
	// ErrClosed is what Do returns after Close.
	ErrClosed = errors.New("httpc: client closed")
	// ErrConnClosed is wrapped by every failure that came before any response byte, so a
	// caller can tell a request the server never answered.
	ErrConnClosed = wire.ErrConnClosed
	// ErrBodyClosed is what Body.Read returns after Close, or when Close broke it off.
	ErrBodyClosed = wire.ErrBodyClosed
	// ErrBodyNotReplayable is what a one-shot BodyFunc returns when called a second time.
	ErrBodyNotReplayable = wire.ErrBodyNotReplayable
)

type (
	// ErrCode is an HTTP/2 error code as on the wire; String gives its RFC 9113 name.
	ErrCode = wire.ErrCode
	// StreamError is a RST_STREAM, the server's (Remote) or ours.
	StreamError = wire.StreamError
	// GoAwayError is the server's GOAWAY, for a stream above LastStreamID or a closed
	// connection.
	GoAwayError = wire.GoAwayError
	// ConnError is a connection error the client detected; Reason names the broken rule.
	ConnError = wire.ConnError
	// ProxyError is a proxy refusing the tunnel; 407 is http.StatusProxyAuthRequired.
	ProxyError = wire.ProxyError
)

// The HTTP/2 error codes of RFC 9113 7.
const (
	ErrCodeNo                 = wire.ErrCodeNo
	ErrCodeProtocol           = wire.ErrCodeProtocol
	ErrCodeInternal           = wire.ErrCodeInternal
	ErrCodeFlowControl        = wire.ErrCodeFlowControl
	ErrCodeSettingsTimeout    = wire.ErrCodeSettingsTimeout
	ErrCodeStreamClosed       = wire.ErrCodeStreamClosed
	ErrCodeFrameSize          = wire.ErrCodeFrameSize
	ErrCodeRefusedStream      = wire.ErrCodeRefusedStream
	ErrCodeCancel             = wire.ErrCodeCancel
	ErrCodeCompression        = wire.ErrCodeCompression
	ErrCodeConnect            = wire.ErrCodeConnect
	ErrCodeEnhanceYourCalm    = wire.ErrCodeEnhanceYourCalm
	ErrCodeInadequateSecurity = wire.ErrCodeInadequateSecurity
	ErrCodeHTTP11Required     = wire.ErrCodeHTTP11Required
)

// Phase is the step of a request that failed. The zero Phase is a failure before any
// connection: an invalid request, a body that would not open, or a closed client.
type Phase int

const (
	// PhaseDial is the TCP connect, to the origin or to the proxy.
	PhaseDial Phase = iota + 1
	// PhaseProxy is the proxy's handshake once connected: its TLS, CONNECT or SOCKS5.
	PhaseProxy
	// PhaseTLS is the TLS handshake with the origin.
	PhaseTLS
	// PhaseWrite is sending the request.
	PhaseWrite
	// PhaseRead is waiting for and reading the response, its body included.
	PhaseRead
)

var _phaseNames = [...]string{
	PhaseDial:  "dial",
	PhaseProxy: "proxy",
	PhaseTLS:   "tls",
	PhaseWrite: "write",
	PhaseRead:  "read",
}

// String returns the phase's lowercase name, or "request" for the zero Phase.
func (p Phase) String() string {
	if p > 0 && int(p) < len(_phaseNames) {
		return _phaseNames[p]
	}
	return "request"
}

// RequestError is every error Do and Body.Read return. Err keeps the cause, for
// errors.Is and errors.As: context.Canceled, *net.OpError, x509 and TLS errors, the
// sentinels above, or the error types above.
type RequestError struct {
	Phase Phase
	Proto Proto // 0 before the protocol is known
	// Reused reports that the connection had carried an earlier request.
	Reused bool
	Err    error
}

func (e *RequestError) Error() string {
	var b strings.Builder
	b.WriteString("httpc: ")
	b.WriteString(e.Phase.String())
	switch e.Proto {
	case ProtoHTTP10:
		b.WriteString(" over HTTP/1.0")
	case ProtoHTTP11:
		b.WriteString(" over HTTP/1.1")
	case ProtoH2:
		b.WriteString(" over HTTP/2")
	}
	if e.Reused {
		b.WriteString(" on a reused connection")
	}
	b.WriteString(": ")
	b.WriteString(e.Err.Error())
	return b.String()
}

// Unwrap returns the cause.
func (e *RequestError) Unwrap() error { return e.Err }

// bodyReadError is the caller's request body failing to read, which the connections pass
// up as is.
type bodyReadError struct{ err error }

func (e *bodyReadError) Error() string { return "read request body: " + e.err.Error() }
func (e *bodyReadError) Unwrap() error { return e.err }

// roundTripPhase is the phase of a failure from a connection's RoundTrip. The connections
// do not say whether the request had gone out, so a socket write failing marks PhaseWrite
// and anything else is PhaseRead.
func roundTripPhase(err error) Phase {
	if _, ok := errors.AsType[*bodyReadError](err); ok {
		return PhaseWrite
	}
	if op, ok := errors.AsType[*net.OpError](err); ok && op.Op == "write" {
		return PhaseWrite
	}
	return PhaseRead
}
