package wire

import (
	"errors"
	"strconv"
)

var (
	// ErrConnClosed wraps every failure that happened before any response byte arrived,
	// so a caller can tell a request the server never answered.
	ErrConnClosed = errors.New("httpc: connection closed before the response")
	// ErrBodyClosed is what Body.Read returns after Close.
	ErrBodyClosed = errors.New("httpc: response body closed")
	// ErrBodyNotReplayable is what a one-shot BodyFunc returns when called a second time.
	ErrBodyNotReplayable = errors.New("httpc: request body cannot be sent again")
)

// ErrCode is an HTTP/2 error code as on the wire (RFC 9113 7).
type ErrCode uint32

const (
	ErrCodeNo                 ErrCode = 0x0
	ErrCodeProtocol           ErrCode = 0x1
	ErrCodeInternal           ErrCode = 0x2
	ErrCodeFlowControl        ErrCode = 0x3
	ErrCodeSettingsTimeout    ErrCode = 0x4
	ErrCodeStreamClosed       ErrCode = 0x5
	ErrCodeFrameSize          ErrCode = 0x6
	ErrCodeRefusedStream      ErrCode = 0x7
	ErrCodeCancel             ErrCode = 0x8
	ErrCodeCompression        ErrCode = 0x9
	ErrCodeConnect            ErrCode = 0xa
	ErrCodeEnhanceYourCalm    ErrCode = 0xb
	ErrCodeInadequateSecurity ErrCode = 0xc
	ErrCodeHTTP11Required     ErrCode = 0xd
)

var _errCodeNames = [...]string{
	ErrCodeNo:                 "NO_ERROR",
	ErrCodeProtocol:           "PROTOCOL_ERROR",
	ErrCodeInternal:           "INTERNAL_ERROR",
	ErrCodeFlowControl:        "FLOW_CONTROL_ERROR",
	ErrCodeSettingsTimeout:    "SETTINGS_TIMEOUT",
	ErrCodeStreamClosed:       "STREAM_CLOSED",
	ErrCodeFrameSize:          "FRAME_SIZE_ERROR",
	ErrCodeRefusedStream:      "REFUSED_STREAM",
	ErrCodeCancel:             "CANCEL",
	ErrCodeCompression:        "COMPRESSION_ERROR",
	ErrCodeConnect:            "CONNECT_ERROR",
	ErrCodeEnhanceYourCalm:    "ENHANCE_YOUR_CALM",
	ErrCodeInadequateSecurity: "INADEQUATE_SECURITY",
	ErrCodeHTTP11Required:     "HTTP_1_1_REQUIRED",
}

// String returns the code's RFC 9113 name, or its hex value when it has none.
func (c ErrCode) String() string {
	if int(c) < len(_errCodeNames) {
		return _errCodeNames[c]
	}
	return "unknown error code 0x" + strconv.FormatUint(uint64(c), 16)
}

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
