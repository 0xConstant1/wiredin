package tls

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/cloudflare/circl/dh/x25519"
	"golang.org/x/crypto/cryptobyte"
)

type HPKESymmetricCipherSuite struct{ KDF, AEAD uint16 }

// GREASEECHExtension is a fake encrypted_client_hello (RFC 9849 §6.2): one of
// CipherSuites, a random config ID, a fresh X25519 key and a random payload of
// L+16 bytes, L one of PayloadLengths. A HelloRetryRequest repeats it.
type GREASEECHExtension struct {
	CipherSuites   []HPKESymmetricCipherSuite
	PayloadLengths []uint16
}

func (*GREASEECHExtension) ExtensionID() uint16 { return extensionEncryptedClientHello }

func (e *GREASEECHExtension) apply(h *clientHelloMsg) error { return nil }
func (e *GREASEECHExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionEncryptedClientHello, func(b *cryptobyte.Builder) { b.AddBytes(h.encryptedClientHello) })
}

func (e *GREASEECHExtension) validate() error {
	if len(e.CipherSuites) == 0 || len(e.PayloadLengths) == 0 {
		return errors.New("tls: GREASEECHExtension needs CipherSuites and PayloadLengths")
	}
	for _, s := range e.CipherSuites {
		if s.KDF < 1 || s.KDF > 3 || s.AEAD < 1 || s.AEAD > 3 {
			return errors.New("tls: GREASEECHExtension offers an unknown HPKE KDF or AEAD")
		}
	}
	return nil
}

func uGreaseECH(e *GREASEECHExtension, r io.Reader) ([]byte, error) {
	var pick [3]byte
	if _, err := io.ReadFull(r, pick[:]); err != nil {
		return nil, err
	}
	suite := e.CipherSuites[int(pick[0])%len(e.CipherSuites)]
	n := int(e.PayloadLengths[int(pick[1])%len(e.PayloadLengths)]) + 16
	// The private key is thrown away, so circl's fixed-base table makes the
	// public key, at half the cost of crypto/ecdh's ladder. Like crypto/ecdh
	// by default, it draws the key from crypto/rand, not r.
	var sk, pk x25519.Key
	rand.Read(sk[:])
	x25519.KeyGen(&pk, &sk)
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddUint8(0)
	b.AddUint16(suite.KDF)
	b.AddUint16(suite.AEAD)
	b.AddUint8(pick[2])
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(pk[:]) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
	return b.Bytes()
}
