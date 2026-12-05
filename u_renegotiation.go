package tls

// [uTLS] Renegotiation hellos as OpenSSL 3.5 and SunJSSE send them: both
// offer the live session; OpenSSL drops everything TLS 1.3-only and ALPN,
// SunJSSE resends the first hello with fresh key shares.

import (
	"bytes"
	"crypto/sha256"
	"io"
)

func isTLS13OnlyExtension(ext TLSExtension) bool {
	switch e := ext.(type) {
	case *SupportedVersionsExtension, *KeyShareExtension, *PSKKeyExchangeModesExtension,
		*CookieExtension, PreSharedKeyExtension, *UtlsCompressCertExtension:
		return true
	case *GenericExtension:
		switch e.Id {
		case extensionPostHandshakeAuth, extensionEarlyData, extensionCertificateAuthorities,
			utlsExtensionCompressCertificate:
			return true
		}
	}
	return false
}

func isTLS13CipherSuite(id uint16) bool {
	return id>>8 == 0x13
}

func isTLS13OnlySignatureScheme(s SignatureScheme) bool {
	switch s {
	case MLDSA44, MLDSA65, MLDSA87, 0x081a, 0x081b, 0x081c:
		return true
	}
	return false
}

// rememberRenegotiationSession keeps the session for the next renegotiation.
func (uconn *UConn) rememberRenegotiationSession(hs *clientHandshakeState, resumed bool) {
	s := uconn.sessionState()
	s.secret = hs.masterSecret
	s.ticket = hs.ticket
	if s.ticket == nil && resumed && hs.session != nil {
		s.ticket = hs.session.ticket
	}
	uconn.wiredin.renegSession = s
	uconn.wiredin.renegSessionID = bytes.Clone(hs.serverHello.sessionId)
}

// renegotiationSession picks what a renegotiation hello offers.
func (uconn *UConn) renegotiationSession() (ticket, sid []byte, offered *SessionState, err error) {
	random := func() ([]byte, error) {
		b := make([]byte, 32)
		_, err := io.ReadFull(uconn.config.rand(), b)
		return b, err
	}
	s := uconn.wiredin.renegSession
	serverID := uconn.wiredin.renegSessionID
	if s == nil || (len(s.ticket) == 0 && len(serverID) == 0) {
		s = nil // nothing resumable
	} else {
		ticket, offered = s.ticket, s
	}
	switch {
	case uconn.JSSERenegotiation && len(serverID) > 0:
		sid = bytes.Clone(serverID)
	case uconn.JSSERenegotiation:
		sid, err = random()
	case len(ticket) > 0:
		h := sha256.Sum256(ticket)
		sid = h[:]
	case s != nil:
		sid = bytes.Clone(serverID)
	}
	return
}

func freshKeyShares(rnd io.Reader, shares []KeyShare) ([]KeyShare, error) {
	out := make([]KeyShare, 0, len(shares))
	for _, ks := range shares {
		ke, err := keyExchangeForCurveID(ks.Group)
		if isGREASEUint16(uint16(ks.Group)) || len(ks.Data) <= 1 || err != nil {
			out = append(out, ks)
			continue
		}
		_, pubs, err := ke.keyShares(rnd)
		if err != nil {
			return nil, err
		}
		for _, p := range pubs {
			if p.group == ks.Group {
				out = append(out, KeyShare{Group: p.group, Data: p.data})
				break
			}
		}
	}
	return out, nil
}

func (uconn *UConn) prepareRenegotiationHello() error {
	jsse := uconn.JSSERenegotiation
	ticket, sid, offered, err := uconn.renegotiationSession()
	if err != nil {
		return err
	}
	exts := make([]TLSExtension, 0, len(uconn.Extensions))
	for _, ext := range uconn.Extensions {
		switch e := ext.(type) {
		case PreSharedKeyExtension, *CookieExtension:
			continue
		case *GenericExtension:
			if e.Id == extensionEarlyData {
				continue
			}
		case *SessionTicketExtension:
			ext = &SessionTicketExtension{Ticket: ticket, Session: offered, Initialized: true}
		case *KeyShareExtension:
			if jsse {
				shares, err := freshKeyShares(uconn.config.rand(), e.KeyShares)
				if err != nil {
					return err
				}
				ext = &KeyShareExtension{KeyShares: shares}
			}
		}
		if !jsse {
			if isTLS13OnlyExtension(ext) {
				continue
			}
			switch e := ext.(type) {
			case *ALPNExtension, *NPNExtension, *ApplicationSettingsExtension, *ApplicationSettingsExtensionNew:
				continue
			case *SupportedCurvesExtension:
				curves := make([]CurveID, 0, len(e.Curves))
				for _, c := range e.Curves {
					if !isTLS13OnlyKeyExchange(c) && !isFFDHEGroup(c) {
						curves = append(curves, c)
					}
				}
				ext = &SupportedCurvesExtension{Curves: curves}
			case *SignatureAlgorithmsExtension:
				schemes := make([]SignatureScheme, 0, len(e.SupportedSignatureAlgorithms))
				for _, s := range e.SupportedSignatureAlgorithms {
					if !isTLS13OnlySignatureScheme(s) {
						schemes = append(schemes, s)
					}
				}
				ext = &SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: schemes}
			}
		}
		exts = append(exts, ext)
	}
	uconn.Extensions = exts

	hello := uconn.HandshakeState.Hello
	suites := make([]uint16, 0, len(hello.CipherSuites))
	for _, s := range hello.CipherSuites {
		if s != FAKE_TLS_EMPTY_RENEGOTIATION_INFO_SCSV && (jsse || !isTLS13CipherSuite(s)) {
			suites = append(suites, s)
		}
	}
	hello.CipherSuites = suites
	if !jsse {
		hello.SupportedVersions = nil
		hello.KeyShares = nil
		hello.PskModes = nil
		hello.AlpnProtocols = nil
		hello.NextProtoNeg = false
	}
	hello.PskIdentities = nil
	hello.PskBinders = nil
	hello.Cookie = nil
	hello.EarlyData = false
	hello.SessionId = sid
	hello.SessionTicket = ticket
	uconn.wiredin.renegOffered = offered
	uconn.HandshakeState.Session = offered
	return nil
}
