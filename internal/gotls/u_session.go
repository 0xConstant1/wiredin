package tls

import (
	"crypto/x509"
	"slices"
	"time"
)

// uSessionCert parses a stored certificate, which may have been accepted by
// the lenient parse when the session was made.
func uSessionCert(der []byte) (*x509.Certificate, error) {
	c, err := globalCertCache.newCert(der)
	if err != nil {
		return parseCertificateLenient(der)
	}
	return c, nil
}

// UWithPeerChain returns a copy of s whose peer and verified chains are
// chain, with extra appended to Extra.
func (s *SessionState) UWithPeerChain(chain []*x509.Certificate, extra []byte) *SessionState {
	out := *s
	out.peerCertificates = chain
	if len(s.verifiedChains) > 0 {
		out.verifiedChains = [][]*x509.Certificate{chain}
	}
	out.Extra = append(slices.Clone(s.Extra), extra)
	return &out
}

// UNewSessionState returns a session made from its parts, with no
// certificates: one the caller shares with a server rather than one a
// handshake made. useBy and ageAdd are for TLS 1.3 client sessions.
func UNewSessionState(isClient bool, version, suite uint16, secret []byte, ems bool, createdAt, useBy uint64, ageAdd uint32) *SessionState {
	return &SessionState{
		isClient: isClient, version: version, cipherSuite: suite, secret: slices.Clone(secret),
		extMasterSecret: ems, createdAt: createdAt, useBy: useBy, ageAdd: ageAdd,
	}
}

// UResumableBy reports whether a hello that does or does not offer
// extended_master_secret can resume s: a TLS 1.2 session only when it agrees,
// as a server aborts or refuses otherwise (RFC 7627, Section 5.3).
func (s *SessionState) UResumableBy(ems bool) bool {
	return s.version >= VersionTLS13 || s.extMasterSecret == ems
}

// UHasPeerChain reports whether s carries the server's certificates.
func (s *SessionState) UHasPeerChain() bool { return len(s.peerCertificates) > 0 }

// UWithoutPeerChain returns a copy of s with no certificates and with Extra
// as given.
func (s *SessionState) UWithoutPeerChain(extra [][]byte) *SessionState {
	out := *s
	out.peerCertificates, out.verifiedChains, out.Extra = nil, nil, extra
	return &out
}

// uDropsTicket reports whether the stack refuses a TLS 1.2 session ticket whose
// lifetime hint is seconds (Stack.TicketLifetime).
func (c *Conn) uDropsTicket(seconds uint32) bool {
	return c.u != nil && c.u.stack.TicketLifetime &&
		(seconds == 0 || time.Duration(seconds)*time.Second > maxSessionTicketLifetime)
}
