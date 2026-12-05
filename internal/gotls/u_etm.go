package tls

// encrypt_then_mac (RFC 7366) for CBC suites.

import (
	"crypto/subtle"
	"io"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

const uExtensionEncryptThenMAC uint16 = 22

func serverHelloHasExtension(raw []byte, ext uint16) bool {
	s := cryptobyte.String(raw)
	var sid cryptobyte.String
	var exts cryptobyte.String
	if !s.Skip(4+2+32) || !s.ReadUint8LengthPrefixed(&sid) || !s.Skip(3) {
		return false
	}
	if s.Empty() || !s.ReadUint16LengthPrefixed(&exts) {
		return false
	}
	for !exts.Empty() {
		var typ uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&body) {
			return false
		}
		if typ == ext {
			return true
		}
	}
	return false
}

// uUseEncryptThenMAC reports whether the spec offered encrypt_then_mac, the
// server echoed it and the suite is CBC.
func (hs *clientHandshakeState) uUseEncryptThenMAC() bool {
	u := hs.c.u
	if u == nil || hs.suite.cipher == nil || hs.serverHello == nil {
		return false
	}
	offered := slices.ContainsFunc(u.spec.Extensions, func(e Extension) bool {
		_, ok := e.(*EncryptThenMACExtension)
		return ok
	})
	return offered && serverHelloHasExtension(hs.serverHello.original, uExtensionEncryptThenMAC)
}

// encryptETM is encrypt for CBC with encrypt_then_mac. TLS 1.0 chains the IV.
func (hc *halfConn) encryptETM(c cbcMode, record, payload []byte, rand io.Reader) ([]byte, error) {
	blockSize := c.BlockSize()
	if hc.version >= VersionTLS11 {
		var iv []byte
		record, iv = sliceForAppend(record, blockSize)
		if _, err := io.ReadFull(rand, iv); err != nil {
			return nil, err
		}
		c.SetIV(iv)
	}
	paddingLen := blockSize - len(payload)%blockSize
	var dst []byte
	record, dst = sliceForAppend(record, len(payload)+paddingLen)
	copy(dst, payload)
	for i := len(payload); i < len(dst); i++ {
		dst[i] = byte(paddingLen - 1)
	}
	c.CryptBlocks(dst, dst)

	n := len(record) - recordHeaderLen
	record[3], record[4] = byte(n>>8), byte(n)
	mac := tls10MAC(hc.mac, hc.scratchBuf[:0], hc.seq[:], record[:recordHeaderLen], record[recordHeaderLen:], nil)
	record = append(record, mac...)

	n = len(record) - recordHeaderLen
	record[3], record[4] = byte(n>>8), byte(n)
	hc.incSeq()
	return record, nil
}

// decryptETM is decrypt for CBC with encrypt_then_mac: MAC first, then decrypt.
func (hc *halfConn) decryptETM(c cbcMode, record []byte) ([]byte, recordType, error) {
	typ := recordType(record[0])
	payload := record[recordHeaderLen:]
	blockSize := c.BlockSize()
	ivLen := 0
	if hc.version >= VersionTLS11 {
		ivLen = blockSize
	}
	macSize := hc.mac.Size()
	if len(payload) < ivLen+blockSize+macSize || (len(payload)-macSize)%blockSize != 0 {
		return nil, 0, alertBadRecordMAC
	}
	n := len(payload) - macSize
	header := append([]byte(nil), record[:recordHeaderLen]...)
	header[3], header[4] = byte(n>>8), byte(n)
	localMAC := tls10MAC(hc.mac, hc.scratchBuf[:0], hc.seq[:], header, payload[:n], nil)
	if subtle.ConstantTimeCompare(localMAC, payload[n:]) != 1 {
		return nil, 0, alertBadRecordMAC
	}
	if ivLen > 0 {
		c.SetIV(payload[:ivLen])
	}
	ct := payload[ivLen:n]
	c.CryptBlocks(ct, ct)
	paddingLen, good := extractPadding(ct)
	if good != 255 {
		return nil, 0, alertBadRecordMAC
	}
	hc.incSeq()
	return ct[:len(ct)-paddingLen], typ, nil
}
