package gcm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"encoding/binary"
	"testing"

	"github.com/0xConstant1/wiredin/internal/shim/fipsaes"
)

var key = bytes.Repeat([]byte{7}, 16)

func stdGCM(t *testing.T) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func block(t *testing.T) *fipsaes.Block {
	b, err := fipsaes.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func xorNonce(iv []byte, seq uint64) []byte {
	n := bytes.Clone(iv)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := range s {
		n[4+i] ^= s[i]
	}
	return n
}

func TestGCMTLS13MatchesStdlib(t *testing.T) {
	g, err := NewGCMForTLS13(block(t))
	if err != nil {
		t.Fatal(err)
	}
	_, c := checked(t)
	for _, g := range []cipher.AEAD{g, c} {
		ref := stdGCM(t)
		iv := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
		for seq := range uint64(3) {
			n := xorNonce(iv, seq)
			got := g.Seal(nil, n, []byte("hello"), []byte("ad"))
			if want := ref.Seal(nil, n, []byte("hello"), []byte("ad")); !bytes.Equal(got, want) {
				t.Fatalf("%T seq %d: %x != %x", g, seq, got, want)
			}
			if pt, err := g.Open(nil, n, got, []byte("ad")); err != nil || string(pt) != "hello" {
				t.Fatalf("%T open: %q %v", g, pt, err)
			}
		}
	}
}

// checked returns the nonce-checking AEADs, which NewGCMForTLS12 and
// NewGCMForTLS13 return only in FIPS 140-3 mode.
func checked(t *testing.T) (tls12, tls13 cipher.AEAD) {
	g, err := newGCM(block(t))
	if err != nil {
		t.Fatal(err)
	}
	return &counterNonce{AEAD: g}, &xorCounterNonce{AEAD: g}
}

func TestGCMChecksOnlyInFIPSMode(t *testing.T) {
	g, _ := NewGCMForTLS13(block(t))
	_, checking := g.(*xorCounterNonce)
	if checking != fips140.Enabled() {
		t.Fatalf("TLS 1.3 AEAD checks nonces: %v, FIPS 140-3 mode: %v", checking, fips140.Enabled())
	}
	g, _ = NewGCMForTLS12(block(t))
	_, checking = g.(*counterNonce)
	if checking != fips140.Enabled() {
		t.Fatalf("TLS 1.2 AEAD checks nonces: %v, FIPS 140-3 mode: %v", checking, fips140.Enabled())
	}
}

func TestGCMTLS13NonceMustIncrease(t *testing.T) {
	_, g := checked(t)
	iv := make([]byte, 12)
	g.Seal(nil, xorNonce(iv, 0), nil, nil)
	g.Seal(nil, xorNonce(iv, 1), nil, nil)
	defer func() {
		if recover() == nil {
			t.Fatal("a repeated nonce did not panic")
		}
	}()
	g.Seal(nil, xorNonce(iv, 1), nil, nil)
}

func TestGCMTLS12NonceMustIncrease(t *testing.T) {
	g, _ := checked(t)
	n := func(c uint64) []byte { return binary.BigEndian.AppendUint64([]byte{0, 0, 0, 1}, c) }
	g.Seal(nil, n(5), nil, nil)
	defer func() {
		if recover() == nil {
			t.Fatal("a decreasing nonce did not panic")
		}
	}()
	g.Seal(nil, n(4), nil, nil)
}
