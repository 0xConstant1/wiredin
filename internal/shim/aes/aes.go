// Package aes stands in for crypto/aes in cipher_suites.go: its blocks are
// *fipsaes.Block, which the mirror passes to the gcm shim.
package aes

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/0xConstant1/wiredin/internal/shim/fipsaes"
)

const BlockSize = aes.BlockSize

type KeySizeError = aes.KeySizeError

func NewCipher(key []byte) (cipher.Block, error) {
	b, err := fipsaes.New(key)
	if err != nil {
		return nil, err
	}
	return b, nil
}
