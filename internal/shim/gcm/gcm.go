// Package gcm stands in for crypto/internal/fips140/aes/gcm's TLS AEADs:
// crypto/cipher's GCM with Go's nonce rules, which are what make it
// approved, so it is built outside FIPS 140-only enforcement. As in Go, the
// rules are checked in FIPS 140-3 mode only; elsewhere the record layer's
// sequence numbers keep nonces unique, and a wrapper on every Seal would
// cost a stack frame.
package gcm

import (
	"crypto/cipher"
	"crypto/fips140"
	"encoding/binary"
	"math"

	"github.com/0xConstant1/wiredin/internal/shim/fipsaes"
)

const nonceSize = 12

func newGCM(b *fipsaes.Block) (g cipher.AEAD, err error) {
	fips140.WithoutEnforcement(func() { g, err = cipher.NewGCM(b.Unwrap()) })
	return g, err
}

// NewGCMForTLS12 requires, in FIPS 140-3 mode, the explicit nonce to count
// up.
func NewGCMForTLS12(b *fipsaes.Block) (cipher.AEAD, error) {
	g, err := newGCM(b)
	if err != nil {
		return nil, err
	}
	if !fips140.Enabled() {
		return g, nil
	}
	return &counterNonce{AEAD: g}, nil
}

// NewGCMForTLS13 requires, in FIPS 140-3 mode, the nonce XOR the first nonce
// to count up.
func NewGCMForTLS13(b *fipsaes.Block) (cipher.AEAD, error) {
	g, err := newGCM(b)
	if err != nil {
		return nil, err
	}
	if !fips140.Enabled() {
		return g, nil
	}
	return &xorCounterNonce{AEAD: g}, nil
}

type counterNonce struct {
	cipher.AEAD
	prefixReady bool
	prefix      uint32
	next        uint64
}

func (g *counterNonce) Seal(dst, nonce, plaintext, data []byte) []byte {
	if len(nonce) != nonceSize {
		panic("crypto/cipher: incorrect nonce length given to GCM")
	}
	if !g.prefixReady {
		g.prefixReady = true
		g.prefix = binary.BigEndian.Uint32(nonce[:4])
	}
	if g.prefix != binary.BigEndian.Uint32(nonce[:4]) {
		panic("crypto/cipher: GCM nonce prefix changed")
	}
	g.next = advance(binary.BigEndian.Uint64(nonce[4:]), g.next)
	return g.AEAD.Seal(dst, nonce, plaintext, data)
}

type xorCounterNonce struct {
	cipher.AEAD
	ready  bool
	prefix uint32
	mask   uint64
	next   uint64
}

func (g *xorCounterNonce) Seal(dst, nonce, plaintext, data []byte) []byte {
	if len(nonce) != nonceSize {
		panic("crypto/cipher: incorrect nonce length given to GCM")
	}
	counter := binary.BigEndian.Uint64(nonce[4:])
	if !g.ready {
		g.ready = true
		g.mask = counter
		g.prefix = binary.BigEndian.Uint32(nonce[:4])
	}
	if g.prefix != binary.BigEndian.Uint32(nonce[:4]) {
		panic("crypto/cipher: GCM nonce prefix changed")
	}
	g.next = advance(counter^g.mask, g.next)
	return g.AEAD.Seal(dst, nonce, plaintext, data)
}

func advance(counter, next uint64) uint64 {
	if counter == math.MaxUint64 {
		panic("crypto/cipher: counter exhausted")
	}
	if counter < next {
		panic("crypto/cipher: counter decreased or remained the same")
	}
	return counter + 1
}
