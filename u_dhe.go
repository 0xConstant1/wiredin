package tls

// [uTLS] TLS 1.2 DHE_RSA (RFC 5246), client side.

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

// OpenSSL 3's bounds on the server's DH prime.
const (
	dheDefaultMinBits = 2048
	dheDefaultMaxBits = 10000
)

// addExtraCipherSuites registers the DISABLED_* and DHE_RSA suites.
func addExtraCipherSuites() {
	for _, s := range []*cipherSuite{
		{DISABLED_TLS_RSA_WITH_AES_256_CBC_SHA256, 32, 32, 16, rsaKA,
			suiteTLS12, cipherAES, macSHA256, nil},
		{DISABLED_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, 32, 48, 16, ecdheECDSAKA,
			suiteECDHE | suiteECSign | suiteTLS12 | suiteSHA384, cipherAES, utlsMacSHA384, nil},
		{DISABLED_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, 32, 48, 16, ecdheRSAKA,
			suiteECDHE | suiteTLS12 | suiteSHA384, cipherAES, utlsMacSHA384, nil},

		{0x009e, 16, 0, 4, dheRSAKA, suiteTLS12, nil, nil, aeadAESGCM},
		{0x009f, 32, 0, 4, dheRSAKA, suiteTLS12 | suiteSHA384, nil, nil, aeadAESGCM},
		{0xccaa, 32, 0, 12, dheRSAKA, suiteTLS12, nil, nil, aeadChaCha20Poly1305},
		{0x0067, 16, 32, 16, dheRSAKA, suiteTLS12, cipherAES, macSHA256, nil},
		{0x006b, 32, 32, 16, dheRSAKA, suiteTLS12, cipherAES, macSHA256, nil},
		{0x0033, 16, 20, 16, dheRSAKA, 0, cipherAES, macSHA1, nil},
		{0x0039, 32, 20, 16, dheRSAKA, 0, cipherAES, macSHA1, nil},
	} {
		if cipherSuiteByIDIn(utlsSupportedCipherSuites, s.id) == nil {
			utlsSupportedCipherSuites = append(utlsSupportedCipherSuites, s)
		}
	}
}

func cipherSuiteByIDIn(list []*cipherSuite, id uint16) *cipherSuite {
	for _, s := range list {
		if s.id == id {
			return s
		}
	}
	return nil
}

func dheRSAKA(version uint16) keyAgreement {
	return &dheKeyAgreement{version: version}
}

type dheKeyAgreement struct {
	version            uint16
	preMasterSecret    []byte
	ckx                *clientKeyExchangeMsg
	group              CurveID // the matching ffdhe group, or 0
	signatureAlgorithm SignatureScheme

	minBits, maxBits             int   // 0: OpenSSL's
	tooSmallAlert, tooLargeAlert alert // 0: OpenSSL's
}

// dheSizeError is a DH prime outside the bounds, with the alert to send.
type dheSizeError struct {
	bits, minBits, maxBits int
	alert                  alert
}

func (e *dheSizeError) Error() string {
	return fmt.Sprintf("tls: server's %d-bit DH prime is outside %d to %d bits", e.bits, e.minBits, e.maxBits)
}

var errDHEServer = errors.New("tls: DHE_RSA is not supported on the server side")

func (ka *dheKeyAgreement) generateServerKeyExchange(*Config, *Certificate, *clientHelloMsg, *serverHelloMsg) (*serverKeyExchangeMsg, error) {
	return nil, errDHEServer
}

func (ka *dheKeyAgreement) processClientKeyExchange(*Config, *Certificate, *clientKeyExchangeMsg, uint16) ([]byte, error) {
	return nil, errDHEServer
}

// dheGroupFor reuses the named ffdhe group when p matches one.
func dheGroupFor(p, g []byte) (*dhGroup, CurveID, error) {
	if bytes.Equal(g, []byte{2}) {
		for id := CurveID(0x0100); id <= 0x0104; id++ {
			if grp := ffdheGroup(id); grp != nil && bytes.Equal(grp.pInt.Bytes(), p) {
				return grp, id, nil
			}
		}
	}
	grp, err := newDHGroup(p, g, 0)
	return grp, 0, err
}

func (ka *dheKeyAgreement) processServerKeyExchange(config *Config, clientHello *clientHelloMsg, serverHello *serverHelloMsg, cert *x509.Certificate, skx *serverKeyExchangeMsg) error {
	s := cryptobyte.String(skx.key)
	var p, g, ys []byte
	if !readUint16LengthPrefixedBytes(&s, &p) || !readUint16LengthPrefixedBytes(&s, &g) || !readUint16LengthPrefixedBytes(&s, &ys) {
		return errServerKeyExchange
	}
	params := skx.key[:len(skx.key)-len(s)]

	// OpenSSL ignores leading zeros.
	p = bytes.TrimLeft(p, "\x00")
	g = bytes.TrimLeft(g, "\x00")
	ys = bytes.TrimLeft(ys, "\x00")
	minBits, maxBits := cmp.Or(ka.minBits, dheDefaultMinBits), cmp.Or(ka.maxBits, dheDefaultMaxBits)
	if bits := bitLen(p); bits < minBits {
		return &dheSizeError{bits, minBits, maxBits, cmp.Or(ka.tooSmallAlert, alertHandshakeFailure)}
	} else if bits > maxBits {
		return &dheSizeError{bits, minBits, maxBits, cmp.Or(ka.tooLargeAlert, alertIllegalParameter)}
	}

	var sig []byte
	if ka.version >= VersionTLS12 {
		var alg uint16
		if !s.ReadUint16(&alg) {
			return errServerKeyExchange
		}
		ka.signatureAlgorithm = SignatureScheme(alg)
	}
	if !readUint16LengthPrefixedBytes(&s, &sig) || !s.Empty() {
		return errServerKeyExchange
	}

	if err := verifyServerKeyExchangeSignature(ka.version, true, ka.signatureAlgorithm, clientHello, serverHello, cert, params, sig); err != nil {
		return err
	}

	grp, id, err := dheGroupFor(p, g)
	if err != nil {
		return errServerKeyExchange
	}
	ka.group = id
	key, err := grp.generateKey(config.rand())
	if err != nil {
		return err
	}
	z, err := key.shared(ys)
	if err != nil {
		return errServerKeyExchange
	}
	// RFC 5246, Section 8.1.2.
	ka.preMasterSecret = bytes.TrimLeft(z, "\x00")

	pub := bytes.TrimLeft(key.pub, "\x00")
	ka.ckx = new(clientKeyExchangeMsg)
	ka.ckx.ciphertext = make([]byte, 2+len(pub))
	ka.ckx.ciphertext[0] = byte(len(pub) >> 8)
	ka.ckx.ciphertext[1] = byte(len(pub))
	copy(ka.ckx.ciphertext[2:], pub)
	return nil
}

func (ka *dheKeyAgreement) generateClientKeyExchange(config *Config, clientHello *clientHelloMsg, cert *x509.Certificate) ([]byte, *clientKeyExchangeMsg, error) {
	if ka.ckx == nil {
		return nil, nil, errors.New("tls: missing ServerKeyExchange message")
	}
	return ka.preMasterSecret, ka.ckx, nil
}

func bitLen(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	return (len(b)-1)*8 + bits.Len8(b[0])
}

func readUint16LengthPrefixedBytes(s *cryptobyte.String, out *[]byte) bool {
	var v cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&v) {
		return false
	}
	*out = v
	return true
}

// verifyServerKeyExchangeSignature checks the signature of an ECDHE or DHE
// ServerKeyExchange.
func verifyServerKeyExchangeSignature(version uint16, isRSA bool, alg SignatureScheme, clientHello *clientHelloMsg, serverHello *serverHelloMsg, cert *x509.Certificate, params, sig []byte) error {
	if version >= VersionTLS12 {
		switch alg {
		case MLDSA44, MLDSA65, MLDSA87:
			return errors.New("tls: server selected ML-DSA with TLS version < 1.3")
		}
		if !isSupportedSignatureAlgorithm(alg, clientHello.supportedSignatureAlgorithms) ||
			!uSchemeMatchesKey(alg, cert.PublicKey) {
			return errors.New("tls: certificate used with invalid signature algorithm")
		}
		sigType, sigHash, err := typeAndHashFromSignatureScheme(alg)
		if err != nil {
			return err
		}
		if sigHash == crypto.SHA1 {
			tlssha1.Value() // ensure godebug is initialized
			tlssha1.IncNonDefault()
		}
		if (sigType == signaturePKCS1v15 || sigType == signatureRSAPSS) != isRSA {
			return errServerKeyExchange
		}
		signed := slices.Concat(clientHello.random, serverHello.random, params)
		if err := verifyHandshakeSignature(sigType, cert.PublicKey, sigHash, signed, sig); err != nil {
			return errors.New("tls: invalid signature by the server certificate: " + err.Error())
		}
		return nil
	}
	sigType, sigHash, err := legacyTypeAndHashFromPublicKey(cert.PublicKey)
	if err != nil {
		return err
	}
	if (sigType == signaturePKCS1v15) != isRSA {
		return errServerKeyExchange
	}
	signed := hashForServerKeyExchange(sigType, clientHello.random, serverHello.random, params)
	if err := verifyLegacyHandshakeSignature(sigType, cert.PublicKey, sigHash, signed, sig); err != nil {
		return errors.New("tls: invalid signature by the server certificate: " + err.Error())
	}
	return nil
}
