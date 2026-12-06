package main

// QUIC v1 Initial decryption (RFC 9001 section 5), to capture a ClientHello
// sent over QUIC.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func expandLabel(secret []byte, label string, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len("tls13 "+label)))
	info = append(info, "tls13 "+label...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

// initialKeys returns the client's Initial key, IV and header protection key.
func initialKeys(dcid []byte) (key, iv, hp []byte) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		panic(err)
	}
	client := expandLabel(initial, "client in", 32)
	return expandLabel(client, "quic key", 16), expandLabel(client, "quic iv", 12), expandLabel(client, "quic hp", 16)
}

func readVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("short varint")
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errors.New("short varint")
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n, nil
}

// decryptInitial removes the protection from the first packet of a datagram
// if it is a QUIC v1 Initial, and returns its DCID and frames.
func decryptInitial(pkt []byte) (dcid []byte, frames []byte, err error) {
	if len(pkt) < 7 || pkt[0]&0xb0 != 0x80 || binary.BigEndian.Uint32(pkt[1:5]) != 1 {
		return nil, nil, errors.New("not a QUIC v1 Initial")
	}
	p := 5
	dlen := int(pkt[p])
	if p+1+dlen+1 > len(pkt) {
		return nil, nil, errors.New("short packet")
	}
	dcid = pkt[p+1 : p+1+dlen]
	p += 1 + dlen
	p += 1 + int(pkt[p])
	token, n, err := readVarint(pkt[min(p, len(pkt)):])
	if err != nil {
		return nil, nil, err
	}
	p += n + int(token)
	length, n, err := readVarint(pkt[min(p, len(pkt)):])
	if err != nil {
		return nil, nil, err
	}
	p += n
	if p+int(length) > len(pkt) || length < 20 {
		return nil, nil, errors.New("short packet")
	}
	key, iv, hp := initialKeys(dcid)
	block, err := aes.NewCipher(hp)
	if err != nil {
		return nil, nil, err
	}
	mask := make([]byte, 16)
	block.Encrypt(mask, pkt[p+4:p+20])
	hdr := append([]byte(nil), pkt[:p]...)
	hdr[0] ^= mask[0] & 0x0f
	pnLen := int(hdr[0]&3) + 1
	var pn uint64
	for i := range pnLen {
		b := pkt[p+i] ^ mask[1+i]
		hdr = append(hdr, b)
		pn = pn<<8 | uint64(b)
	}
	aesKey, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(aesKey)
	if err != nil {
		return nil, nil, err
	}
	nonce := append([]byte(nil), iv...)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	frames, err = aead.Open(nil, nonce, pkt[p+pnLen:p+int(length)], hdr)
	if err != nil {
		return nil, nil, err
	}
	return dcid, frames, nil
}

var errIncomplete = errors.New("ClientHello incomplete")

// reassembleCrypto returns the handshake message the CRYPTO frames carry, or
// errIncomplete while part of it is missing.
func reassembleCrypto(frames [][]byte) ([]byte, error) {
	var buf []byte
	have := map[int]bool{}
	for _, f := range frames {
		for len(f) > 0 {
			switch f[0] {
			case 0x00, 0x01: // PADDING, PING
				f = f[1:]
			case 0x06:
				off, n1, err := readVarint(f[1:])
				if err != nil {
					return nil, err
				}
				l, n2, err := readVarint(f[1+n1:])
				if err != nil {
					return nil, err
				}
				start := 1 + n1 + n2
				if uint64(len(f)-start) < l || off+l > 1<<20 {
					return nil, errors.New("bad CRYPTO frame")
				}
				if end := int(off + l); end > len(buf) {
					buf = append(buf, make([]byte, end-len(buf))...)
				}
				copy(buf[off:], f[start:start+int(l)])
				for i := range int(l) {
					have[int(off)+i] = true
				}
				f = f[start+int(l):]
			default:
				return nil, fmt.Errorf("frame type %#x", f[0])
			}
		}
	}
	for i := range min(4, len(buf)) {
		if !have[i] {
			return nil, errIncomplete
		}
	}
	if len(buf) < 4 {
		return nil, errIncomplete
	}
	n := 4 + (int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3]))
	if len(buf) < n {
		return nil, errIncomplete
	}
	for i := range n {
		if !have[i] {
			return nil, errIncomplete
		}
	}
	return buf[:n], nil
}

// captureQUIC reads Initial packets from one connection until they carry a
// whole ClientHello, and returns the bare message.
func captureQUIC(pc net.PacketConn) ([]byte, error) {
	var dcid []byte
	var frames [][]byte
	buf := make([]byte, 65536)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		d, f, err := decryptInitial(buf[:n])
		if err != nil {
			continue
		}
		if dcid == nil {
			dcid = append([]byte(nil), d...)
		} else if string(d) != string(dcid) {
			continue
		}
		frames = append(frames, f)
		msg, err := reassembleCrypto(frames)
		if err == nil {
			return msg, nil
		}
		if !errors.Is(err, errIncomplete) {
			return nil, err
		}
	}
}

func listenQUIC(addr string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	pc.SetDeadline(time.Now().Add(2 * time.Minute))
	return pc, nil
}
