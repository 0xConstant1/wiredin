package tls

import (
	"bytes"
	"crypto/sha256"
	stdtls "crypto/tls"
	"errors"
	"io"
	"slices"
)

// Renegotiation hellos as OpenSSL 3.5 and SunJSSE send them: both offer the
// live session; OpenSSL drops everything TLS 1.3-only and ALPN, SunJSSE
// resends the first hello with fresh key shares. Chrome and Firefox offer no
// session and drop ALPN; Chrome reshuffles, Firefox sends no key shares.

const uExtensionCompressCertificate uint16 = 27

// uOpenSSLRenegDrops are the extensions OpenSSL leaves out of a renegotiation hello.
var uOpenSSLRenegDrops = map[uint16]bool{
	extensionSupportedVersions: true, extensionKeyShare: true, extensionPSKModes: true,
	uExtensionPostHandshakeAuth: true, extensionCertificateAuthorities: true,
	uExtensionCompressCertificate: true,
	extensionALPN:                 true, 13172: true, 17513: true, 17613: true, // ALPN, NPN, ALPS
}

func uTLS13OnlyGroup(g stdtls.CurveID) bool {
	return isTLS13OnlyKeyExchange(CurveID(g)) || isFFDHEGroup(CurveID(g)) || g>>8 == 0x02 ||
		(g >= 0x1f && g <= 0x21) // brainpoolP256r1tls13 to brainpoolP512r1tls13
}

func uTLS13OnlyScheme(s stdtls.SignatureScheme) bool {
	return (s >= 0x0904 && s <= 0x0906) || (s >= 0x081a && s <= 0x081c)
}

// uRenegotiationSpec is the spec a renegotiation hello renders under mode.
func uRenegotiationSpec(s *ClientHelloSpec, mode RenegMode) *ClientHelloSpec {
	openssl, boring, nss := mode == RenegOpenSSL, mode == RenegBoringSSL, mode == RenegNSS
	out := &ClientHelloSpec{CompressionMethods: s.CompressionMethods}
	for _, id := range s.CipherSuites {
		if id != scsvRenegotiation && (!openssl || id>>8 != 0x13) {
			out.CipherSuites = append(out.CipherSuites, id)
		}
	}
	for _, e := range s.Extensions {
		switch id := e.ExtensionID(); {
		case id == extensionPreSharedKey || id == extensionCookie || id == extensionEarlyData:
			continue
		case openssl && uOpenSSLRenegDrops[id]:
			continue
		case (boring || nss) && id == extensionALPN, boring && (id == 17513 || id == 17613),
			nss && id == uExtensionCompressCertificate:
			continue
		}
		if _, ok := e.(*KeyShareExtension); ok && nss {
			e = &KeyShareExtension{}
		}
		if openssl {
			switch x := e.(type) {
			case *SupportedCurvesExtension:
				e = &SupportedCurvesExtension{Curves: slices.DeleteFunc(slices.Clone(x.Curves), uTLS13OnlyGroup)}
			case *SignatureAlgorithmsExtension:
				e = &SignatureAlgorithmsExtension{Schemes: slices.DeleteFunc(slices.Clone(x.Schemes), uTLS13OnlyScheme)}
			}
		}
		out.Extensions = append(out.Extensions, e)
	}
	if boring {
		out.Extensions = ShuffleChromeExtensions(out.Extensions)
	}
	return out
}

// uRenegSession is the live session, kept for the next renegotiation.
type uRenegSession struct {
	session  *SessionState
	serverID []byte
}

func (c *Conn) uRenegMode() RenegMode {
	if c.u == nil {
		return RenegGo
	}
	return c.u.stack.Renegotiation
}

func (c *Conn) uRememberSession(hs *clientHandshakeState) {
	if c.u != nil && c.u.renegData != nil {
		c.input.Reset(c.u.renegData)
		c.u.renegData = nil
	}
	if c.uRenegMode() == RenegGo {
		return
	}
	// OpenSSL sends no ALPN when it renegotiates and keeps the first protocol.
	if c.handshakes == 0 {
		c.u.protocol = c.clientProtocol
	} else if len(hs.hello.alpnProtocols) == 0 {
		c.clientProtocol = c.u.protocol
	}
	s := c.sessionState()
	s.secret = hs.masterSecret
	s.ticket = hs.ticket
	if s.ticket == nil && c.didResume && hs.session != nil {
		s.ticket = hs.session.ticket
	}
	c.u.reneg = &uRenegSession{session: s, serverID: bytes.Clone(hs.serverHello.sessionId)}
}

// uRenegotiationOffer picks the ticket and session ID a renegotiation hello
// offers, and the session they resume.
func uRenegotiationOffer(mode RenegMode, r *uRenegSession, rnd io.Reader) (ticket, sid []byte, offered *SessionState, err error) {
	if mode == RenegBoringSSL || mode == RenegNSS {
		return nil, nil, nil, nil
	}
	var serverID []byte
	if r != nil {
		serverID = r.serverID
		if r.session != nil && (len(r.session.ticket) > 0 || len(serverID) > 0) {
			ticket, offered = r.session.ticket, r.session
		}
	}
	switch {
	case mode == RenegSunJSSE && len(serverID) > 0:
		sid = bytes.Clone(serverID)
	case mode == RenegSunJSSE:
		sid = make([]byte, 32)
		if _, err = io.ReadFull(rnd, sid); err != nil {
			err = errors.New("tls: short read from Rand: " + err.Error())
		}
	case len(ticket) > 0:
		h := sha256.Sum256(ticket)
		sid = h[:]
	case offered != nil:
		sid = bytes.Clone(serverID)
	}
	return
}

// uRenegotiationSession sets what a renegotiation hello offers and returns
// the session it may resume.
func (c *Conn) uRenegotiationSession(hello *clientHelloMsg) (*SessionState, error) {
	mode := c.uRenegMode()
	if mode == RenegGo || c.handshakes == 0 {
		return nil, nil
	}
	c.u.renegHello = true
	ticket, sid, offered, err := uRenegotiationOffer(mode, c.u.reneg, c.config.rand())
	if err != nil {
		return nil, err
	}
	hello.sessionId, hello.sessionTicket = sid, ticket
	return offered, nil
}

// uRenegotiation is Config.Renegotiation, or under a stack's mode freely when
// the server supports secure renegotiation (RFC 5746) and never otherwise, as
// OpenSSL and SunJSSE refuse unsafe renegotiation by default.
func (c *Conn) uRenegotiation() RenegotiationSupport {
	if c.uRenegMode() != RenegGo {
		if !c.secureRenegotiation {
			return RenegotiateNever
		}
		return RenegotiateFreelyAsClient
	}
	return c.config.Renegotiation
}

// uRefuseRenegotiation answers a HelloRequest the client will not follow:
// OpenSSL and SunJSSE send a warning and carry on, Go fails the connection.
func (c *Conn) uRefuseRenegotiation() error {
	if c.uRenegMode() == RenegGo {
		return c.sendAlert(alertNoRenegotiation)
	}
	c.out.Lock()
	defer c.out.Unlock()
	_, err := c.writeRecordLocked(recordTypeAlert, []byte{alertLevelWarning, byte(alertNoRenegotiation)})
	return err
}

const uMaxRenegData = 1 << 20

// uKeepRenegAppData keeps application data that arrives between a
// renegotiation hello and the ServerHello, where the stack does, up to
// uMaxRenegData bytes. Empty records are left to Go. c.in is locked.
func (c *Conn) uKeepRenegAppData(data []byte) bool {
	if c.u == nil || !c.u.renegHello || !(c.u.stack.RenegAppData || c.u.stack.RenegAppDataAbort) ||
		c.isHandshakeComplete.Load() || len(data) == 0 || len(c.u.renegData)+len(data) > uMaxRenegData {
		return false
	}
	c.u.renegData = append(c.u.renegData, data...)
	c.u.renegAbort = c.u.stack.RenegAppDataAbort
	return true
}

// uRenegAnswered fails the connection with unexpected_message when the
// server's renegotiation flight ends a renegotiation the stack abandons.
func (c *Conn) uRenegAnswered() {
	if c.u == nil || !c.u.renegAbort {
		return
	}
	c.u.renegAbort = false
	c.out.Lock()
	err := c.sendAlertLocked(alertUnexpectedMessage)
	c.flush() // the handshake buffers its writes
	c.out.Unlock()
	c.in.setErrorLocked(&uAlertError{alert: err, msg: "tls: renegotiation abandoned after interleaved application data"})
}
