package tls

import (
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
	// AwaitCloseNotify has the socket stay open after Close sent close_notify until the
	// server's arrives or it closes, for at most this long, as a program does that calls
	// SSL_shutdown twice. Close itself returns at once.
	AwaitCloseNotify time.Duration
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
	// at any version in a first handshake that timed out or still runs, as
	// the JDK does. A HandshakeContext whose deadline passes sends both
	// too; one that is cancelled sends nothing. In a renegotiation Close
	// sends close_notify alone, as CloseWrite does.
	CloseUserCanceled bool
	// FullRecords fills application data records up to the most a record
	// holds from the first write on, as OpenSSL, .NET and the JDK do, in
	// place of Go's small records for the first 128 KiB.
	FullRecords bool
	// NoTicketWithPSK leaves session_ticket out of a hello that offers a TLS
	// 1.3 session, as NSS does.
	NoTicketWithPSK bool
	// Nagle leaves Nagle's algorithm on for a socket that lets the client
	// choose (a SetNoDelay method, as *net.TCPConn's), as the JDK does and Go
	// does not: a write waits for the server to acknowledge the one before.
	Nagle bool
	// TicketLifetime drops a TLS 1.2 session ticket whose lifetime hint is 0
	// or above seven days, as the JDK does. Go's servers send 0.
	TicketLifetime bool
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
	HRRCCS HRRCCSMode
	// CCSApart puts the TLS 1.3 compatibility ChangeCipherSpec, and that of
	// a TLS 1.2 resumption, in a write of its own.
	CCSApart bool
	// KeyExchangeApart puts the TLS 1.2 ClientKeyExchange flight in a write
	// before ChangeCipherSpec and Finished. With CCSApart and Stack.Nagle in
	// effect those two are written apart as well, as the JDK does: Nagle's
	// algorithm joins them while the key exchange is not acknowledged. On a
	// socket without it they share a write, for the same segments.
	KeyExchangeApart bool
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
		Nagle:              true,
		TicketLifetime:     true,
	}
}

// BoringSSL is Chrome's, measured. Chrome's first long write on a new connection, a WebSocket
// message of 70000 octets, went out in full records.
func BoringSSL() Stack {
	return Stack{
		Alerts:               AlertMap{FailureUnofferedSuite: 47},
		Renegotiation:        RenegBoringSSL,
		Writes:               WriteShaping{HRRCCS: HRRCCSWithHello, LateCCS: true},
		Resumption:           ResumePerHostPort,
		NoCloseNotify:        true,
		FalseStart:           true,
		RejectBrainpoolChain: true,
		FullRecords:          true,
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

		NoTicketWithPSK: true,
	}
}

func (c *Conn) uCloseNotify() bool { return c.u == nil || !c.u.stack.NoCloseNotify }

// uSendClose is closeNotify for Close, after a warning user_canceled under
// TLS 1.3 for Stack.CloseUserCanceled. It sends nothing for Stack.NoCloseNotify.
func (c *Conn) uSendClose() error {
	if !c.uCloseNotify() {
		return nil
	}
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

// uCloseSocket closes the socket for Close, whose alert ended in alertErr, or leaves it to
// uAwaitClose.
func (c *Conn) uCloseSocket(alertErr error) error {
	if alertErr == nil && c.uAwaitClose() {
		return nil
	}
	return c.conn.Close()
}

// uAwaitClose has the socket close once the server answers Close's close_notify, for
// Stack.AwaitCloseNotify, and reports whether it does. A Read that still runs is one Close
// is to break, so it waits for nothing then.
func (c *Conn) uAwaitClose() bool {
	if c.u == nil || c.u.stack.AwaitCloseNotify <= 0 || !c.closeNotifySent || !c.in.TryLock() {
		return false
	}
	if c.in.err != nil || c.input.Len() > 0 {
		c.in.Unlock()
		return false
	}
	c.conn.SetReadDeadline(time.Now().Add(c.u.stack.AwaitCloseNotify))
	go func() {
		defer c.in.Unlock()
		for c.input.Len() == 0 { // application data ends the wait, as in OpenSSL
			if c.readRecord() != nil {
				break
			}
			for c.hand.Len() > 0 && c.in.err == nil {
				if c.handlePostHandshakeMessage() != nil {
					break
				}
			}
		}
		c.input.Reset(nil)
		c.in.setErrorLocked(net.ErrClosed)
		c.conn.Close()
	}()
	return true
}

func (c *Conn) uFullRecords() bool { return c.u != nil && c.u.stack.FullRecords }

// UClientWithStack is UClient behaving as stack.
func UClientWithStack(conn net.Conn, config *Config, spec *ClientHelloSpec, stack Stack) *Conn {
	c := UClient(conn, config, spec)
	stack.Alerts = maps.Clone(stack.Alerts)
	c.u.stack = stack
	c.out.uPad = stack.TLS13Padding
	if stack.Nagle {
		if s, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
			c.u.nagle = s.SetNoDelay(false) == nil
		}
	}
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
