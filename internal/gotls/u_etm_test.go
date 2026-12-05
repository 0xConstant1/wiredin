package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"slices"
	"strings"
	"testing"
)

func TestGenericETMRejected(t *testing.T) {
	s := handshakeSpec(nil, VersionTLS12)
	s.Extensions = append(s.Extensions, &GenericExtension{ID: 22})
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "EncryptThenMACExtension") {
		t.Fatalf("Validate: %v", err)
	}
}

func TestEncryptThenMACRoundTrip(t *testing.T) {
	suite := cipherSuiteByID(0xc028)
	if suite == nil {
		t.Fatal("0xc028 not available")
	}
	key := make([]byte, suite.keyLen)
	macKey := make([]byte, suite.macLen)
	rand.Read(key)
	rand.Read(macKey)
	var out, in halfConn
	out.version, in.version = VersionTLS12, VersionTLS12
	out.cipher = suite.cipher(key, make([]byte, 16), false)
	out.mac = suite.mac(macKey)
	in.cipher = suite.cipher(key, make([]byte, 16), true)
	in.mac = suite.mac(macKey)
	out.etm, in.etm = true, true

	for _, size := range []int{0, 1, 15, 16, 17, 1000} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		record, err := out.encrypt([]byte{23, 3, 3, 0, 0}, payload, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pt, typ, err := in.decrypt(record)
		if err != nil || typ != 23 || !bytes.Equal(pt, payload) {
			t.Fatalf("size %d: %v %v", size, typ, err)
		}
	}
	record, _ := out.encrypt([]byte{23, 3, 3, 0, 0}, []byte("x"), rand.Reader)
	record[len(record)-1] ^= 1
	if _, _, err := in.decrypt(record); err == nil {
		t.Fatal("tampered record accepted")
	}
}

func etmHalfConns(t *testing.T, version uint16) (out, in *halfConn, key, macKey, iv []byte) {
	suite := cipherSuiteByID(0x0039) // DHE_RSA_WITH_AES_256_CBC_SHA
	if suite == nil {
		t.Fatal("0x0039 not registered")
	}
	key, macKey, iv = make([]byte, suite.keyLen), make([]byte, suite.macLen), make([]byte, suite.ivLen)
	rand.Read(key)
	rand.Read(macKey)
	rand.Read(iv)
	out, in = &halfConn{version: version}, &halfConn{version: version}
	out.cipher, out.mac = suite.cipher(key, iv, false), suite.mac(macKey)
	in.cipher, in.mac = suite.cipher(key, iv, true), suite.mac(macKey)
	out.etm, in.etm = true, true
	return
}

// TestEncryptThenMACRecordFormat checks records against ones built with
// crypto/aes and crypto/hmac.
func TestEncryptThenMACRecordFormat(t *testing.T) {
	for _, version := range []uint16{VersionTLS10, VersionTLS11, VersionTLS12} {
		out, in, key, macKey, iv := etmHalfConns(t, version)
		block, _ := aes.NewCipher(key)
		chained := iv
		for seq, payload := range [][]byte{[]byte("first record"), bytes.Repeat([]byte{7}, 33), {}} {
			hdr := []byte{23, byte(version >> 8), byte(version), 0, 0}
			record, err := out.encrypt(slices.Clone(hdr), payload, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			body := record[recordHeaderLen:]
			mac, enc := body[len(body)-sha1.Size:], body[:len(body)-sha1.Size]
			recIV, ct := chained, enc
			if version >= VersionTLS11 {
				recIV, ct = enc[:aes.BlockSize], enc[aes.BlockSize:]
			}
			pad := aes.BlockSize - len(payload)%aes.BlockSize
			pt := append(slices.Clone(payload), bytes.Repeat([]byte{byte(pad - 1)}, pad)...)
			want := make([]byte, len(pt))
			cipher.NewCBCEncrypter(block, recIV).CryptBlocks(want, pt)
			if !bytes.Equal(ct, want) {
				t.Fatalf("%x record %d: ciphertext differs from CBC with the expected IV", version, seq)
			}
			h := hmac.New(sha1.New, macKey)
			h.Write([]byte{0, 0, 0, 0, 0, 0, 0, byte(seq), 23, byte(version >> 8), byte(version),
				byte(len(enc) >> 8), byte(len(enc))})
			h.Write(enc)
			if !hmac.Equal(mac, h.Sum(nil)) {
				t.Fatalf("%x record %d: MAC isn't over IV and ciphertext", version, seq)
			}
			chained = slices.Clone(ct[len(ct)-aes.BlockSize:]) // decrypt works in place

			got, typ, err := in.decrypt(record)
			if err != nil || typ != 23 || !bytes.Equal(got, payload) {
				t.Fatalf("%x record %d: decrypt: %v", version, seq, err)
			}
		}
	}
}
