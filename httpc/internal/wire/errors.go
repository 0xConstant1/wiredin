package wire

import (
	"errors"
	"strconv"

	"github.com/0xConstant1/wiredin"
)

var (
	// ErrConnClosed wraps every failure that happened before any response byte arrived,
	// so a caller can tell a request the server never answered.
	ErrConnClosed = errors.New("httpc: connection closed before the response")
	// ErrBodyClosed is what Body.Read returns after Close, or when Close broke it off.
	ErrBodyClosed = errors.New("httpc: response body closed")
	// ErrBodyNotReplayable is what a one-shot BodyFunc returns when called a second time.
	ErrBodyNotReplayable = errors.New("httpc: request body cannot be sent again")
)

// UnsentError marks a request that failed before the connection took any of it. It reads as
// the failure it wraps.
type UnsentError struct{ Err error }

func (e *UnsentError) Error() string { return e.Err.Error() }

// Unwrap returns the failure.
func (e *UnsentError) Unwrap() error { return e.Err }

// ErrCode is an HTTP/2 error code as on the wire (RFC 9113 7); String gives its name.
type ErrCode = wiredin.H2ErrorCode

const (
	ErrCodeNo                 = wiredin.H2NoError
	ErrCodeProtocol           = wiredin.H2ProtocolError
	ErrCodeInternal           = wiredin.H2InternalError
	ErrCodeFlowControl        = wiredin.H2FlowControlError
	ErrCodeSettingsTimeout    = wiredin.H2SettingsTimeout
	ErrCodeStreamClosed       = wiredin.H2StreamClosed
	ErrCodeFrameSize          = wiredin.H2FrameSizeError
	ErrCodeRefusedStream      = wiredin.H2RefusedStream
	ErrCodeCancel             = wiredin.H2Cancel
	ErrCodeCompression        = wiredin.H2CompressionError
	ErrCodeConnect            = wiredin.H2ConnectError
	ErrCodeEnhanceYourCalm    = wiredin.H2EnhanceYourCalm
	ErrCodeInadequateSecurity = wiredin.H2InadequateSecurity
	ErrCodeHTTP11Required     = wiredin.H2HTTP11Required
)

// StreamError is a RST_STREAM, the server's (Remote) or ours.
type StreamError struct {
	StreamID uint32
	Code     ErrCode
	Remote   bool
}

func (e *StreamError) Error() string {
	by := "client"
	if e.Remote {
		by = "server"
	}
	return "httpc: stream " + strconv.FormatUint(uint64(e.StreamID), 10) + " reset by " + by +
		": " + e.Code.String()
}

// GoAwayError is the server's GOAWAY, for a stream above LastStreamID or a closed conn.
type GoAwayError struct {
	LastStreamID uint32
	Code         ErrCode
	Debug        string
}

func (e *GoAwayError) Error() string {
	s := "httpc: server sent GOAWAY with last stream " +
		strconv.FormatUint(uint64(e.LastStreamID), 10) + ": " + e.Code.String()
	if e.Debug != "" {
		s += " " + strconv.Quote(e.Debug)
	}
	return s
}

// ConnError is a connection error the client detected; Reason names the broken rule.
type ConnError struct {
	Cause  wiredin.ConnErrorCause
	Code   ErrCode
	Reason string
}

func (e *ConnError) Error() string {
	return "httpc: connection error " + e.Code.String() + ": " + e.Reason
}

// ProxyError is a proxy refusing the tunnel; 407 is http.StatusProxyAuthRequired.
type ProxyError struct {
	StatusCode int
	Status     string // the reason phrase, such as "Proxy Authentication Required"
}

func (e *ProxyError) Error() string {
	return "httpc: proxy refused the tunnel: " + strconv.Itoa(e.StatusCode) + " " + e.Status
}

// HeldBodyError is the end of a request's context while its body still waited for the server's
// 100 (Continue). Err is the context's error.
type HeldBodyError struct{ Err error }

func (e *HeldBodyError) Error() string { return e.Err.Error() }
func (e *HeldBodyError) Unwrap() error { return e.Err }
