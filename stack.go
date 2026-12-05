package wiredin

import gotls "github.com/0xConstant1/wiredin/internal/gotls"

// Stack is how a client stack behaves beyond its ClientHello: alerts, write
// shaping, renegotiation, SNI and DHE bounds. The zero Stack is Go's behaviour.
type (
	Stack             = gotls.Stack
	FailureKind       = gotls.FailureKind
	AlertMap          = gotls.AlertMap
	RenegMode         = gotls.RenegMode
	SNIPolicy         = gotls.SNIPolicy
	WriteShaping      = gotls.WriteShaping
	ResumePolicy      = gotls.ResumePolicy
	CloseNotifyPolicy = gotls.CloseNotifyPolicy
	HRRCCSMode        = gotls.HRRCCSMode
)

const (
	FailureDHEPrimeTooSmall     = gotls.FailureDHEPrimeTooSmall
	FailureDHEPrimeTooLarge     = gotls.FailureDHEPrimeTooLarge
	FailureHandshakeEOF         = gotls.FailureHandshakeEOF
	FailureKeyExchangeSignature = gotls.FailureKeyExchangeSignature
	FailureUnofferedSuite       = gotls.FailureUnofferedSuite

	RenegGo      = gotls.RenegGo
	RenegOpenSSL = gotls.RenegOpenSSL
	RenegSunJSSE = gotls.RenegSunJSSE

	SNIAlways      = gotls.SNIAlways
	SNIRequiresDot = gotls.SNIRequiresDot

	HRRCCSAlone          = gotls.HRRCCSAlone
	HRRCCSWithHello      = gotls.HRRCCSWithHello
	HRRCCSBeforeFinished = gotls.HRRCCSBeforeFinished

	ResumePerHost     = gotls.ResumePerHost
	ResumePerHostPort = gotls.ResumePerHostPort
	ResumeNever       = gotls.ResumeNever

	CloseNotifyAlways    = gotls.CloseNotifyAlways
	CloseNotifyNever     = gotls.CloseNotifyNever
	CloseNotifyAfterPeer = gotls.CloseNotifyAfterPeer
)

// OpenSSL3 is OpenSSL 3's client (also .NET on Linux, Python, curl).
func OpenSSL3() Stack { return gotls.OpenSSL3() }

// SunJSSE25 is the JDK 25 client.
func SunJSSE25() Stack { return gotls.SunJSSE25() }

// BoringSSL is Go's behaviour until a BoringSSL client is measured.
func BoringSSL() Stack { return gotls.BoringSSL() }
