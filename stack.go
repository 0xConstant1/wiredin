package wiredin

import (
	"reflect"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// Stack is how a client stack behaves beyond its ClientHello: alerts, write
// shaping, renegotiation, SNI, DHE bounds, when it verifies the server's
// certificate, how it sizes and pads records and what it sends on Close. The
// zero Stack is Go's behaviour.
type (
	Stack        = gotls.Stack
	FailureKind  = gotls.FailureKind
	AlertMap     = gotls.AlertMap
	RenegMode    = gotls.RenegMode
	SNIPolicy    = gotls.SNIPolicy
	WriteShaping = gotls.WriteShaping
	ResumePolicy = gotls.ResumePolicy
	HRRCCSMode   = gotls.HRRCCSMode
	// LateVerifyMode is which certificate checks wait for the end of the handshake.
	LateVerifyMode = gotls.LateVerifyMode
)

const (
	FailureDHEPrimeTooSmall     = gotls.FailureDHEPrimeTooSmall
	FailureDHEPrimeTooLarge     = gotls.FailureDHEPrimeTooLarge
	FailureHandshakeEOF         = gotls.FailureHandshakeEOF
	FailureKeyExchangeSignature = gotls.FailureKeyExchangeSignature
	FailureUnofferedSuite       = gotls.FailureUnofferedSuite
	// FailureCloseNotifyInHandshake: unmapped, no alert; 0 answers with close_notify.
	FailureCloseNotifyInHandshake = gotls.FailureCloseNotifyInHandshake
	// FailureUnknownCA: the chain leads to no trusted root, whatever else is wrong with it.
	FailureUnknownCA = gotls.FailureUnknownCA
	// FailureCertificateExpired: a trusted certificate for the name, past its NotAfter.
	FailureCertificateExpired = gotls.FailureCertificateExpired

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

	LateVerifyNone = gotls.LateVerifyNone
	// LateVerifyAll: the chain, name and callbacks after the handshake; a failure sends nothing (.NET).
	LateVerifyAll = gotls.LateVerifyAll
	// LateVerifyName: the name after the handshake; a failure sends what Close sends (OkHttp on the JDK).
	LateVerifyName = gotls.LateVerifyName
)

// OpenSSL3 is OpenSSL 3's client (Python, curl). .NET on Linux uses OpenSSL but
// differs in its EOF alert and verifies the certificate after the handshake.
func OpenSSL3() Stack { return gotls.OpenSSL3() }

// SunJSSE25 is the JDK 25 client under OkHttp, which checks the server's
// name after the handshake.
func SunJSSE25() Stack { return gotls.SunJSSE25() }

// BoringSSL is Chrome's, measured.
func BoringSSL() Stack { return gotls.BoringSSL() }

// NSS is Firefox's, measured.
func NSS() Stack { return gotls.NSS() }

// conscrypt is Android's platform TLS, BoringSSL without Chrome's own False Start and chain
// rule. OkHttp 5's connections in the lab closed with close_notify, left Nagle's algorithm
// on, which joined what it flushed apart, and wrote an HTTP/1 head and its 1 KiB body as one
// record on a new connection. The rest is unmeasured.
func conscrypt() Stack {
	s := BoringSSL()
	s.FalseStart, s.RejectBrainpoolChain, s.NoCloseNotify = false, false, false
	s.Nagle = true
	return s
}

// dotNet is .NET's HttpClient on Linux, measured in the conformance lab:
// OpenSSL 3 without an alert when the server closes mid-handshake,
// abandoning a renegotiation that application data interleaves, and
// verifying the server's certificate after the handshake, closing without an
// alert when it fails. .NET 10 resumes sessions; the server-name key is
// OpenSSL3's, unmeasured.
func dotNet() Stack {
	s := OpenSSL3()
	delete(s.Alerts, FailureHandshakeEOF)
	s.LateVerify = LateVerifyAll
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

// nzbget is NZBGet's: a new OpenSSL context per connection, so it never resumes, a
// close_notify for which it awaits the server's, and Nagle's algorithm left on, which joined
// the lines it writes one by one.
func nzbget() Stack {
	s := OpenSSL3()
	s.Resumption = ResumeNever
	s.NoCloseNotify = false
	s.AwaitCloseNotify = time.Minute
	s.Nagle = true
	return s
}

// curl is the curl command-line tool on OpenSSL 3. curl 8.23.0 offered the last session of the
// same host and port to the next connection of one process, over TLS 1.3, and sent
// close_notify. It also resumed TLS 1.2 sessions by session ID, which wiredin does not: the
// hello has no session_ticket.
func curl() Stack {
	s := OpenSSL3()
	s.Resumption = ResumePerHostPort
	s.NoCloseNotify = false
	return s
}

var namedStacks = []struct {
	name  string
	stack func() Stack
}{
	{"boringssl", BoringSSL}, {"nss", NSS}, {"conscrypt", conscrypt},
	{"openssl3", OpenSSL3}, {"sunjsse25", SunJSSE25}, {"go", func() Stack { return Stack{} }},
	{"dotnet", dotNet}, {"dotnet6", dotNet6}, {"urllib", urllib}, {"nzbget", nzbget},
	{"curl", curl},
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
