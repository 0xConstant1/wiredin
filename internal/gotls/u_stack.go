package tls

import (
	"io"
	"maps"
	"net"
)

// Stack is how a client stack behaves beyond its ClientHello. The zero Stack
// is Go's behaviour; built-ins hold what conformance measured.
type Stack struct {
	// Alerts sends these alerts for the failures; unmapped kinds keep Go's.
	Alerts        AlertMap
	Renegotiation RenegMode
	// HRRCookieAfter places the cookie in the second ClientHello right after
	// the extension with this ID, unless the spec places it itself.
	HRRCookieAfter         uint16
	DHEMinBits, DHEMaxBits int // 0: OpenSSL's 2048 and 10000
	SNI                    SNIPolicy
	Writes                 WriteShaping
	Resumption             ResumePolicy
	CloseNotify            CloseNotifyPolicy
}

// CloseNotifyPolicy is when Close sends close_notify.
type CloseNotifyPolicy int

const (
	CloseNotifyAlways CloseNotifyPolicy = iota // as Go
	CloseNotifyNever
	CloseNotifyAfterPeer // only once a read saw the server close
)

// ResumePolicy is which sessions a connection may resume.
type ResumePolicy int

const (
	ResumePerHost     ResumePolicy = iota // sessions of the same server name, as Go
	ResumePerHostPort                     // sessions of the same server name and port
	ResumeNever
)

// FailureKind is a handshake failure a stack answers with its own alert.
type FailureKind int

const (
	FailureDHEPrimeTooSmall FailureKind = iota + 1
	FailureDHEPrimeTooLarge
	FailureHandshakeEOF         // the server closed mid-handshake
	FailureKeyExchangeSignature // a bad ServerKeyExchange signature
	FailureUnofferedSuite       // the server chose a cipher suite the client did not offer
)

type AlertMap map[FailureKind]uint8

// RenegMode is how a client renegotiates when the server asks. A stack mode
// accepts every secure renegotiation, whatever Config.Renegotiation says.
type RenegMode int

const (
	RenegGo      RenegMode = iota // Config.Renegotiation, resending the hello as is
	RenegOpenSSL                  // a TLS 1.2-only hello offering the live session
	RenegSunJSSE                  // the first hello again, offering the live session
)

type SNIPolicy int

const (
	SNIAlways      SNIPolicy = iota // except for IP addresses, as Go
	SNIRequiresDot                  // only for host names with a dot
)

// WriteShaping is how the client's handshake records are grouped into writes.
type WriteShaping struct {
	HRRCCS           HRRCCSMode
	CCSApart         bool // the TLS 1.3 compatibility ChangeCipherSpec in a write of its own
	KeyExchangeApart bool // the TLS 1.2 ClientKeyExchange flight before ChangeCipherSpec
}

// HRRCCSMode is where the compatibility ChangeCipherSpec goes after a HelloRetryRequest.
type HRRCCSMode int

const (
	HRRCCSAlone          HRRCCSMode = iota // its own write before the second hello
	HRRCCSWithHello                        // in the second hello's write
	HRRCCSBeforeFinished                   // not before the second hello, only before Finished
)

func OpenSSL3() Stack {
	return Stack{
		Alerts: AlertMap{FailureDHEPrimeTooSmall: 40, FailureDHEPrimeTooLarge: 47,
			FailureHandshakeEOF: 50, FailureKeyExchangeSignature: 51, FailureUnofferedSuite: 47},
		Renegotiation:  RenegOpenSSL,
		HRRCookieAfter: extensionKeyShare,
		DHEMinBits:     2048, DHEMaxBits: 10000,
		Writes:      WriteShaping{HRRCCS: HRRCCSWithHello},
		CloseNotify: CloseNotifyNever,
	}
}

// SunJSSE25 is the JDK 25 client.
func SunJSSE25() Stack {
	return Stack{
		Alerts: AlertMap{FailureDHEPrimeTooSmall: 47, FailureDHEPrimeTooLarge: 47,
			FailureHandshakeEOF: 40, FailureUnofferedSuite: 47},
		Renegotiation:  RenegSunJSSE,
		HRRCookieAfter: extensionSupportedVersions,
		DHEMinBits:     1024, DHEMaxBits: 8192,
		SNI:        SNIRequiresDot,
		Writes:     WriteShaping{HRRCCS: HRRCCSBeforeFinished, CCSApart: true, KeyExchangeApart: true},
		Resumption: ResumePerHostPort, CloseNotify: CloseNotifyAfterPeer,
	}
}

// BoringSSL is Chrome's: Go's behaviour apart from its session cache, keyed
// by host and port, and no close_notify.
func BoringSSL() Stack { return Stack{Resumption: ResumePerHostPort, CloseNotify: CloseNotifyNever} }

func (c *Conn) uCloseNotify() bool {
	if c.u == nil {
		return true
	}
	switch c.u.stack.CloseNotify {
	case CloseNotifyNever:
		return false
	case CloseNotifyAfterPeer:
		// A Read still running has not seen the server close.
		if !c.in.TryLock() {
			return false
		}
		defer c.in.Unlock()
		return c.in.err == io.EOF
	}
	return true
}

// UClientWithStack is UClient behaving as stack.
func UClientWithStack(conn net.Conn, config *Config, spec *ClientHelloSpec, stack Stack) *Conn {
	c := UClient(conn, config, spec)
	stack.Alerts = maps.Clone(stack.Alerts)
	c.u.stack = stack
	return c
}

func (u *uState) alert(k FailureKind, def alert) alert {
	if u != nil {
		if a, ok := u.stack.Alerts[k]; ok {
			return alert(a)
		}
	}
	return def
}
