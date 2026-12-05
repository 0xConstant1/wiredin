// Package fipsaes stands in for crypto/internal/fips140/aes: a Block wraps a
// crypto/aes block and hands CBC to it, keeping its fast path.
package fipsaes

import (
	"crypto/aes"
	"crypto/cipher"
)

type Block struct{ b cipher.Block }

func New(key []byte) (*Block, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &Block{b}, nil
}

func (b *Block) BlockSize() int          { return aes.BlockSize }
func (b *Block) Encrypt(dst, src []byte) { b.b.Encrypt(dst, src) }
func (b *Block) Decrypt(dst, src []byte) { b.b.Decrypt(dst, src) }

// Unwrap returns the crypto/aes block.
func (b *Block) Unwrap() cipher.Block { return b.b }

func (b *Block) NewCBCEncrypter(iv []byte) cipher.BlockMode { return cipher.NewCBCEncrypter(b.b, iv) }
func (b *Block) NewCBCDecrypter(iv []byte) cipher.BlockMode { return cipher.NewCBCDecrypter(b.b, iv) }
