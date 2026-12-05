// Package boring stands in for crypto/internal/boring without BoringCrypto.
package boring

import (
	"crypto/cipher"
	"io"
)

const Enabled = false

// Unreachable marks code unreachable with BoringCrypto; a no-op without it.
func Unreachable() {}

var RandReader io.Reader = unavailable{}

type unavailable struct{}

func (unavailable) Read([]byte) (int, error) { panic("boringcrypto: not available") }

func NewGCMTLS(cipher.Block) (cipher.AEAD, error)   { panic("boringcrypto: not available") }
func NewGCMTLS13(cipher.Block) (cipher.AEAD, error) { panic("boringcrypto: not available") }
