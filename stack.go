package wiredin

import (
	"reflect"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// Stack is how a client stack behaves beyond its ClientHello: alerts, write
// shaping, renegotiation, SNI and DHE bounds. The zero Stack is Go's behaviour.
type (
	Stack        = gotls.Stack
	FailureKind  = gotls.FailureKind
	AlertMap     = gotls.AlertMap
	RenegMode    = gotls.RenegMode
	SNIPolicy    = gotls.SNIPolicy
	WriteShaping = gotls.WriteShaping
	ResumePolicy = gotls.ResumePolicy
	HRRCCSMode   = gotls.HRRCCSMode
)

const (
	FailureDHEPrimeTooSmall     = gotls.FailureDHEPrimeTooSmall
	FailureDHEPrimeTooLarge     = gotls.FailureDHEPrimeTooLarge
	FailureHandshakeEOF         = gotls.FailureHandshakeEOF
	FailureKeyExchangeSignature = gotls.FailureKeyExchangeSignature
	FailureUnofferedSuite       = gotls.FailureUnofferedSuite
	// FailureCloseNotifyInHandshake: unmapped, no alert; 0 answers with close_notify.
	FailureCloseNotifyInHandshake = gotls.FailureCloseNotifyInHandshake

	RenegGo      = gotls.RenegGo
	RenegOpenSSL = gotls.RenegOpenSSL
	RenegSunJSSE = gotls.RenegSunJSSE
	// RenegBoringSSL: the first hello reshuffled, offering no session, ALPN or ALPS.
	RenegBoringSSL = gotls.RenegBoringSSL
	// RenegNSS: the first hello offering no session, ALPN, certificate compression or key shares.
	RenegNSS = gotls.RenegNSS

	SNIAlways      = gotls.SNIAlways
	SNIRequiresDot = gotls.SNIRequiresDot

	HRRCCSAlone          = gotls.HRRCCSAlone
	HRRCCSWithHello      = gotls.HRRCCSWithHello
	HRRCCSBeforeFinished = gotls.HRRCCSBeforeFinished

	ResumePerHost     = gotls.ResumePerHost
	ResumePerHostPort = gotls.ResumePerHostPort
	ResumeNever       = gotls.ResumeNever
)

// OpenSSL3 is OpenSSL 3's client (Python, curl). .NET on Linux uses OpenSSL but
// differs in its DHE and EOF alerts.
func OpenSSL3() Stack { return gotls.OpenSSL3() }

// SunJSSE25 is the JDK 25 client.
func SunJSSE25() Stack { return gotls.SunJSSE25() }

// BoringSSL is Chrome's, measured.
func BoringSSL() Stack { return gotls.BoringSSL() }

// NSS is Firefox's, measured.
func NSS() Stack { return gotls.NSS() }

func conscrypt() Stack {
	s := BoringSSL()
	s.FalseStart, s.RejectBrainpoolChain = false, false
	return s
}

// dotNet is .NET's HttpClient on Linux, measured in the conformance lab:
// OpenSSL 3 without an alert when the server closes mid-handshake, and
// abandoning a renegotiation that application data interleaves. .NET 10
// resumes sessions; the server-name key is OpenSSL3's, unmeasured.
func dotNet() Stack {
	s := OpenSSL3()
	delete(s.Alerts, FailureHandshakeEOF)
	s.RenegAppData, s.RenegAppDataAbort = false, true
	return s
}

// dotNet6 is dotNet without resumption: .NET 6 on Linux offers no session.
func dotNet6() Stack {
	s := dotNet()
	s.Resumption = ResumeNever
	return s
}

// urllib is Python's urllib with no context: a new OpenSSL context per
// request, so it never resumes, and no close_notify.
func urllib() Stack {
	s := OpenSSL3()
	s.Resumption = ResumeNever
	return s
}

var namedStacks = []struct {
	name  string
	stack func() Stack
}{
	{"boringssl", BoringSSL}, {"nss", NSS}, {"conscrypt", conscrypt},
	{"openssl3", OpenSSL3}, {"sunjsse25", SunJSSE25}, {"go", func() Stack { return Stack{} }},
	{"dotnet", dotNet}, {"dotnet6", dotNet6}, {"urllib", urllib},
}

func stackByName(name string) (Stack, bool) {
	for _, n := range namedStacks {
		if n.name == name {
			return n.stack(), true
		}
	}
	return Stack{}, false
}

func stackName(s Stack) (string, bool) {
	for _, n := range namedStacks {
		if reflect.DeepEqual(n.stack(), s) {
			return n.name, true
		}
	}
	return "", false
}
