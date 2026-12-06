package tls

import (
	"crypto/x509"
	"slices"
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
