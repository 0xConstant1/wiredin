package tls

// Delegated credentials (RFC 9345) in TLS 1.3.

import (
	"bytes"
	"crypto"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const uExtensionDelegatedCredentials uint16 = 34

var uOIDDelegationUsage = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 44363, 44}

// uDCMaxValidity is the longest a delegated credential may stay valid.
const uDCMaxValidity = 7 * 24 * time.Hour

// DelegatedCredentialsExtension offers delegated credentials signed with
// Schemes. A server's credential is verified and its key then checks the
// CertificateVerify.
type DelegatedCredentialsExtension struct{ Schemes []stdtls.SignatureScheme }

func (*DelegatedCredentialsExtension) ExtensionID() uint16 { return uExtensionDelegatedCredentials }

func (e *DelegatedCredentialsExtension) apply(h *clientHelloMsg) error { return nil }
func (e *DelegatedCredentialsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	renderSchemes(b, uExtensionDelegatedCredentials, e.Schemes)
}

type uDelegatedCredential struct {
	cred      []byte // the signed Credential
	validTime uint32 // seconds after the leaf's NotBefore
	verifyAlg SignatureScheme
	publicKey crypto.PublicKey
	algorithm SignatureScheme
	signature []byte
}

func uParseDelegatedCredential(b []byte) (*uDelegatedCredential, error) {
	s := cryptobyte.String(b)
	dc := &uDelegatedCredential{}
	var spki, sig cryptobyte.String
	if !s.ReadUint32(&dc.validTime) || !s.ReadUint16((*uint16)(&dc.verifyAlg)) ||
		!s.ReadUint24LengthPrefixed(&spki) || len(spki) == 0 {
		return nil, errors.New("tls: malformed delegated credential")
	}
	dc.cred = b[:len(b)-len(s)]
	if !s.ReadUint16((*uint16)(&dc.algorithm)) || !s.ReadUint16LengthPrefixed(&sig) || !s.Empty() {
		return nil, errors.New("tls: malformed delegated credential")
	}
	dc.signature = sig
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		if pub, err = parseExtraPublicKey(spki); err != nil {
			return nil, fmt.Errorf("tls: delegated credential key: %w", err)
		}
	}
	dc.publicKey = pub
	return dc, nil
}

// uVerifyDelegatedCredential checks dc per RFC 9345 section 4.1.3 for a
// CertificateVerify signed with cvAlg; offered are the extension's schemes
// and sigalgs the hello's signature_algorithms.
func uVerifyDelegatedCredential(dc *uDelegatedCredential, leaf *x509.Certificate, now time.Time, cvAlg SignatureScheme, offered, sigalgs []SignatureScheme) error {
	expiry := leaf.NotBefore.Add(time.Duration(dc.validTime) * time.Second)
	switch {
	case !now.Before(expiry):
		return errors.New("tls: delegated credential expired")
	case expiry.Sub(now) > uDCMaxValidity:
		return errors.New("tls: delegated credential valid for more than 7 days")
	case !slices.Contains(offered, dc.verifyAlg):
		return fmt.Errorf("tls: delegated credential for %v, which we did not offer", dc.verifyAlg)
	case cvAlg != dc.verifyAlg:
		return fmt.Errorf("tls: CertificateVerify uses %v, the delegated credential %v", cvAlg, dc.verifyAlg)
	case leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!slices.ContainsFunc(leaf.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(uOIDDelegationUsage) }):
		return errors.New("tls: certificate does not allow delegated credentials")
	case !slices.Contains(sigalgs, dc.algorithm):
		return fmt.Errorf("tls: delegated credential signed with %v, which we did not offer", dc.algorithm)
	}
	sigType, hash, err := typeAndHashFromSignatureScheme(dc.algorithm)
	if err != nil || sigType == signaturePKCS1v15 || hash == crypto.SHA1 {
		return fmt.Errorf("tls: delegated credential signed with %v", dc.algorithm)
	}
	var msg bytes.Buffer
	msg.Write(bytes.Repeat([]byte{0x20}, 64))
	msg.WriteString("TLS, server delegated credentials\x00")
	msg.Write(leaf.Raw)
	msg.Write(dc.cred)
	msg.Write([]byte{byte(dc.algorithm >> 8), byte(dc.algorithm)})
	if err := verifyHandshakeSignature(sigType, leaf.PublicKey, hash, msg.Bytes(), dc.signature); err != nil {
		return errors.New("tls: bad delegated credential signature: " + err.Error())
	}
	return nil
}

func (c *Conn) uDelegatedCredentials() *DelegatedCredentialsExtension {
	for _, e := range c.u.spec.Extensions {
		if x, ok := e.(*DelegatedCredentialsExtension); ok {
			return x
		}
	}
	return nil
}

// uServerCertificate keeps the delegated credential of a raw TLS 1.3
// Certificate's leaf entry. c.in is locked.
func (c *Conn) uServerCertificate(data []byte) {
	if c.u == nil {
		return
	}
	c.u.dc = nil
	if c.uRejectChain(data) {
		return
	}
	if c.vers != VersionTLS13 {
		return
	}
	s := cryptobyte.String(data[4:])
	var ctx, list, leaf cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&ctx) || !s.ReadUint24LengthPrefixed(&list) || !list.ReadUint24LengthPrefixed(&leaf) {
		return
	}
	exts, ok := uExtMap(list)
	if !ok {
		return
	}
	body, ok := exts[uExtensionDelegatedCredentials]
	if !ok {
		return
	}
	if c.uDelegatedCredentials() == nil {
		c.uFail(alertUnsupportedExtension, "tls: server sent a delegated credential we did not offer")
		return
	}
	dc, err := uParseDelegatedCredential(body)
	if err != nil {
		c.uFail(alertDecodeError, err.Error())
		return
	}
	c.u.dc = dc
}

// uCheckDelegatedCredential verifies the server's delegated credential, if
// it sent one, for a CertificateVerify signed with alg.
func (hs *clientHandshakeStateTLS13) uCheckDelegatedCredential(alg SignatureScheme) error {
	c := hs.c
	if c.u == nil || c.u.dc == nil {
		return nil
	}
	err := uVerifyDelegatedCredential(c.u.dc, c.peerCertificates[0], c.config.time(), alg,
		schemes(c.uDelegatedCredentials().Schemes), hs.hello.supportedSignatureAlgorithms)
	if err != nil {
		c.sendAlert(alertIllegalParameter)
	}
	return err
}

// uServerKey is the key that signs the server's CertificateVerify.
func (c *Conn) uServerKey() crypto.PublicKey {
	if c.u != nil && c.u.dc != nil {
		return c.u.dc.publicKey
	}
	return c.peerCertificates[0].PublicKey
}
