package tls

import (
	"errors"
	"maps"
	"net"
	"time"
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
	// HelloRecordVersion is the version in the records sent before the
	// server picks one, such as the ClientHello's. 0 sends TLS 1.0, as Go,
	// browsers and OpenSSL do.
	HelloRecordVersion uint16
	Writes             WriteShaping
	Resumption         ResumePolicy
	NoCloseNotify      bool // Close shuts the connection without close_notify
	// RenegAppData keeps application data that arrives between a
	// renegotiation ClientHello and the ServerHello, for Read after the
	// renegotiation. Unset, it fails the connection as Go does.
	RenegAppData bool
	// RenegAppDataAbort keeps such data too, but then abandons the
	// renegotiation once the server has answered, with unexpected_message
	// in place of the client's next flight, as .NET does.
	RenegAppDataAbort bool
	// FalseStart sends application data after the client's Finished in a
	// full TLS 1.2 handshake, before the server's Finished, when ALPN was
	// negotiated and the suite is ECDHE with an AEAD (RFC 7918).
	FalseStart bool
	// RejectBrainpoolChain fails the handshake without an alert when any
	// certificate the server sends has a brainpool key, as Chrome does.
	RejectBrainpoolChain bool
	// LateVerify is which checks of the server's certificate wait until the
	// client's Finished is sent and, in TLS 1.2, the server's is read.
	LateVerify LateVerifyMode
	// TLS13Padding pads every record the client encrypts under TLS 1.3 keys
	// with this many zero bytes, and fits a record's content into the 2^14
	// bytes of plaintext with them, as the JDK's 16. It is 0 to 255.
	TLS13Padding int
	// CloseUserCanceled has Close send a warning user_canceled before
	// close_notify under TLS 1.3, unless the server sent close_notify, and
	// at any version after a first handshake that timed out, as the JDK
	// does. CloseWrite sends close_notify alone.
	CloseUserCanceled bool
	// FullRecords fills application data records up to the most a record
	// holds from the first write on, as OpenSSL, .NET and the JDK do, in
	// place of Go's small records for the first 128 KiB.
	FullRecords bool
}

// LateVerifyMode is which certificate checks wait for the end of the
// handshake. A late failure ends the handshake: Handshake returns it and the
// connection is unusable. Any late check turns off FalseStart.
type LateVerifyMode int

const (
	LateVerifyNone LateVerifyMode = iota // all in the handshake, as Go
	// LateVerifyAll verifies the chain and name, then runs
	// VerifyPeerCertificate and VerifyConnection, as .NET does on Linux. A
	// failure sends no alert and no close_notify. The server's signatures
	// are still checked with the leaf's key in the handshake.
	LateVerifyAll
	// LateVerifyName verifies the chain in the handshake without the name,
	// then the name, as OkHttp on the JDK does. A name failure sends what
	// Close sends.
	LateVerifyName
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
	// The server sent close_notify mid-handshake. Unmapped, the client
	// sends no alert; 0 answers with close_notify.
	FailureCloseNotifyInHandshake
	// The server's chain leads to no trusted root (x509.UnknownAuthorityError),
	// whatever else is wrong with it: OpenSSL and the JDK check trust first.
	FailureUnknownCA
	// A trusted certificate whose NotAfter has passed and whose name matches.
	FailureCertificateExpired
)

type AlertMap map[FailureKind]uint8

// RenegMode is how a client renegotiates when the server asks. A stack mode
// accepts every secure renegotiation, whatever Config.Renegotiation says.
type RenegMode int

const (
	RenegGo        RenegMode = iota // Config.Renegotiation, resending the hello as is
	RenegOpenSSL                    // a TLS 1.2-only hello offering the live session
	RenegSunJSSE                    // the first hello again, offering the live session
	RenegBoringSSL                  // the first hello reshuffled, offering no session, ALPN or ALPS
	RenegNSS                        // the first hello offering no session, ALPN, certificate compression or key shares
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
	// LateCCS holds the TLS 1.3 compatibility ChangeCipherSpec until the
	// client's second flight, as BoringSSL and NSS do.
	LateCCS bool
	// LateClientKeys holds the TLS 1.3 compatibility ChangeCipherSpec and
	// the client's handshake keys until its second flight, as OpenSSL does:
	// alerts before it go in the clear.
	LateClientKeys bool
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
			FailureHandshakeEOF: 50, FailureKeyExchangeSignature: 51, FailureUnofferedSuite: 47,
			FailureUnknownCA: 48, FailureCertificateExpired: 45},
		Renegotiation:  RenegOpenSSL,
		HRRCookieAfter: extensionKeyShare,
		DHEMinBits:     2048, DHEMaxBits: 10000,
		Writes:        WriteShaping{HRRCCS: HRRCCSWithHello, LateClientKeys: true},
		NoCloseNotify: true,
		RenegAppData:  true,
		FullRecords:   true,
	}
}

// SunJSSE25 is the JDK 25 client under OkHttp, which checks the server's name.
func SunJSSE25() Stack {
	return Stack{
		Alerts: AlertMap{FailureDHEPrimeTooSmall: 47, FailureDHEPrimeTooLarge: 47,
			FailureHandshakeEOF: 40, FailureUnofferedSuite: 47, FailureCloseNotifyInHandshake: 0,
			FailureUnknownCA: 46, FailureCertificateExpired: 45},
		Renegotiation:  RenegSunJSSE,
		HRRCookieAfter: extensionSupportedVersions,
		DHEMinBits:     1024, DHEMaxBits: 8192,
		SNI:                SNIRequiresDot,
		HelloRecordVersion: VersionTLS12,
		Writes:             WriteShaping{HRRCCS: HRRCCSBeforeFinished, CCSApart: true, KeyExchangeApart: true},
		Resumption:         ResumePerHostPort,
		RenegAppData:       true,
		LateVerify:         LateVerifyName,
		TLS13Padding:       16,
		CloseUserCanceled:  true,
		FullRecords:        true,
	}
}

// BoringSSL is Chrome's, measured.
func BoringSSL() Stack {
	return Stack{
		Alerts:               AlertMap{FailureUnofferedSuite: 47},
		Renegotiation:        RenegBoringSSL,
		Writes:               WriteShaping{HRRCCS: HRRCCSWithHello, LateCCS: true},
		Resumption:           ResumePerHostPort,
		NoCloseNotify:        true,
		FalseStart:           true,
		RejectBrainpoolChain: true,
	}
}

// NSS is Firefox's, measured. Firefox wrote an HTTP/1 head and its 1 KiB body as one
// record on a new connection, which Go's small first records would split.
func NSS() Stack {
	return Stack{
		Alerts:         AlertMap{FailureUnofferedSuite: 47},
		Renegotiation:  RenegNSS,
		HRRCookieAfter: extensionSignatureAlgorithms,
		Writes:         WriteShaping{HRRCCS: HRRCCSWithHello, LateCCS: true},
		Resumption:     ResumePerHostPort,
		RenegAppData:   true,
		FullRecords:    true,
	}
}

func (c *Conn) uCloseNotify() bool { return c.u == nil || !c.u.stack.NoCloseNotify }

// uSendClose is closeNotify for Close, after a warning user_canceled under
// TLS 1.3 for Stack.CloseUserCanceled.
func (c *Conn) uSendClose() error {
	if c.u != nil && c.u.stack.CloseUserCanceled && c.vers == VersionTLS13 && !c.u.peerClosed.Load() {
		c.out.Lock()
		if !c.closeNotifySent {
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			c.writeRecordLocked(recordTypeAlert, []byte{alertLevelWarning, byte(alertUserCanceled)})
		}
		c.out.Unlock()
	}
	return c.closeNotify()
}

// uCloseInHandshake sends a warning user_canceled and close_notify for
// Stack.CloseUserCanceled when Close follows a first handshake that timed
// out, as the JDK does when its socket closes mid-handshake. Close during a
// handshake running in another goroutine closes the socket as Go does.
func (c *Conn) uCloseInHandshake() error {
	if c.u == nil || !c.u.stack.CloseUserCanceled || c.quic != nil || !c.handshakeMutex.TryLock() {
		return nil
	}
	defer c.handshakeMutex.Unlock()
	var ne net.Error
	if c.isHandshakeComplete.Load() || !errors.As(c.handshakeErr, &ne) || !ne.Timeout() {
		return nil
	}
	c.out.Lock()
	defer c.out.Unlock()
	if c.out.err != nil {
		return nil
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	// The failed handshake flushed what it buffered; the JDK writes each alert apart.
	c.buffering = false
	c.writeRecordLocked(recordTypeAlert, []byte{alertLevelWarning, byte(alertUserCanceled)})
	_, err := c.writeRecordLocked(recordTypeAlert, []byte{alertLevelWarning, byte(alertCloseNotify)})
	return err
}

func (c *Conn) uFullRecords() bool { return c.u != nil && c.u.stack.FullRecords }

// UClientWithStack is UClient behaving as stack.
func UClientWithStack(conn net.Conn, config *Config, spec *ClientHelloSpec, stack Stack) *Conn {
	c := UClient(conn, config, spec)
	stack.Alerts = maps.Clone(stack.Alerts)
	c.u.stack = stack
	c.out.uPad = stack.TLS13Padding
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

// uZeros is TLS 1.3 padding, up to the most a stack may ask for.
var uZeros [255]byte
