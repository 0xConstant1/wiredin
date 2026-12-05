package tls

import (
	"crypto/hmac"
	"crypto/sha512"
	"hash"
)

// uCipherSuites are TLS 1.2 suites crypto/tls doesn't implement. Only a
// spec that lists them offers them.
var uCipherSuites = []*cipherSuite{
	{0x003d, 32, 32, 16, rsaKA, suiteTLS12, cipherAES, macSHA256, nil},
	{0xc024, 32, 48, 16, ecdheECDSAKA, suiteECDHE | suiteECSign | suiteTLS12 | suiteSHA384, cipherAES, uMacSHA384, nil},
	{0xc028, 32, 48, 16, ecdheRSAKA, suiteECDHE | suiteTLS12 | suiteSHA384, cipherAES, uMacSHA384, nil},

	{0x009e, 16, 0, 4, dheRSAKA, suiteTLS12, nil, nil, aeadAESGCM},
	{0x009f, 32, 0, 4, dheRSAKA, suiteTLS12 | suiteSHA384, nil, nil, aeadAESGCM},
	{0xccaa, 32, 0, 12, dheRSAKA, suiteTLS12, nil, nil, aeadChaCha20Poly1305},
	{0x0067, 16, 32, 16, dheRSAKA, suiteTLS12, cipherAES, macSHA256, nil},
	{0x006b, 32, 32, 16, dheRSAKA, suiteTLS12, cipherAES, macSHA256, nil},
	{0x0033, 16, 20, 16, dheRSAKA, 0, cipherAES, macSHA1, nil},
	{0x0039, 32, 20, 16, dheRSAKA, 0, cipherAES, macSHA1, nil},
}

func uCipherSuiteByID(id uint16) *cipherSuite {
	for _, s := range uCipherSuites {
		if s.id == id {
			return s
		}
	}
	return nil
}

func uMacSHA384(key []byte) hash.Hash {
	return hmac.New(sha512.New384, key)
}
