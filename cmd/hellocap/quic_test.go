package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func readHex(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestInitialRFC9001(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	key, iv, hp := initialKeys(dcid)
	for _, c := range []struct {
		name      string
		got, want []byte
	}{
		{"key", key, mustHex("1f369613dd76d5467730efcbe3b1a22d")},
		{"iv", iv, mustHex("fa044b2f42a3fd3b46fb255c")},
		{"hp", hp, mustHex("9f50449e04a0e810283a1e9933adedd2")},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s %x, want %x", c.name, c.got, c.want)
		}
	}
	gotDCID, frames, err := decryptInitial(readHex(t, "testdata/rfc9001-a2-packet.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotDCID, dcid) {
		t.Errorf("DCID %x", gotDCID)
	}
	crypto := readHex(t, "testdata/rfc9001-a2-crypto.hex")
	if len(frames) != 1162 || !bytes.Equal(frames[:len(crypto)], crypto) || bytes.ContainsFunc(frames[len(crypto):], func(r rune) bool { return r != 0 }) {
		t.Errorf("frames %x", frames[:min(len(frames), 64)])
	}
	msg, err := reassembleCrypto([][]byte{frames})
	if err != nil || !bytes.Equal(msg, crypto[4:]) {
		t.Errorf("reassembled %x, %v", msg, err)
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func cryptoFrame(off int, data []byte) []byte {
	f := []byte{0x06}
	f = appendVarint(f, uint64(off))
	f = appendVarint(f, uint64(len(data)))
	return append(f, data...)
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	default:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	}
}

func TestReassembleOutOfOrder(t *testing.T) {
	msg := make([]byte, 1500)
	rand.Read(msg)
	n := 1500 - 4
	msg[0], msg[1], msg[2], msg[3] = 1, 0, byte(n>>8), byte(n)
	p1 := append(cryptoFrame(1000, msg[1000:]), 0, 0, 0, 0x01, 0)
	p2 := append(append([]byte{0x01}, cryptoFrame(0, msg[:500])...), cryptoFrame(500, msg[500:1000])...)
	got, err := reassembleCrypto([][]byte{p1, p2})
	if err != nil || !bytes.Equal(got, msg) {
		t.Errorf("reassembled %d bytes, %v", len(got), err)
	}
	if _, err := reassembleCrypto([][]byte{p1}); err == nil {
		t.Error("reassembled a message with a gap")
	}
}
