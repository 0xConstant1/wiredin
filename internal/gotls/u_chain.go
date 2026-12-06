package tls

import (
	"errors"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// uRejectChain fails the handshake without an alert when the stack rejects
// a brainpool key anywhere in the server's Certificate message.
func (c *Conn) uRejectChain(data []byte) bool {
	if !c.isClient || !c.u.stack.RejectBrainpoolChain {
		return false
	}
	s := cryptobyte.String(data[4:])
	var ctx, list cryptobyte.String
	if c.vers == VersionTLS13 && !s.ReadUint8LengthPrefixed(&ctx) {
		return false
	}
	if !s.ReadUint24LengthPrefixed(&list) {
		return false
	}
	for !list.Empty() {
		var der, exts cryptobyte.String
		if !list.ReadUint24LengthPrefixed(&der) {
			return false
		}
		if c.vers == VersionTLS13 && !list.ReadUint16LengthPrefixed(&exts) {
			return false
		}
		if key, err := parseExtraPublicKey(certSPKI(der)); err == nil {
			if _, ok := key.(*brainpoolPublicKey); ok {
				c.in.setErrorLocked(errors.New("tls: server sent a certificate with a brainpool key"))
				return true
			}
		}
	}
	return false
}

// certSPKI returns a certificate's subjectPublicKeyInfo, or nil.
func certSPKI(der []byte) []byte {
	s := cryptobyte.String(der)
	var cert, tbs cryptobyte.String
	if !s.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil
	}
	tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific())
	for range 5 { // serial, signature, issuer, validity, subject
		var skip cryptobyte.String
		var tag cbasn1.Tag
		if !tbs.ReadAnyASN1(&skip, &tag) {
			return nil
		}
	}
	var spki cryptobyte.String
	if !tbs.ReadASN1Element(&spki, cbasn1.SEQUENCE) {
		return nil
	}
	return spki
}
