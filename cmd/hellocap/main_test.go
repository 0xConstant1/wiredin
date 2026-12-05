package main

import (
	"crypto/tls"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"testing"
)

func TestCapture(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: "localhost"})
		if err == nil {
			c.Close()
		}
	}()
	raw, err := capture(ln)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 9 || raw[0] != 0x16 || raw[1] != 3 || raw[5] != 1 {
		t.Fatalf("capture starts %x", raw[:min(len(raw), 9)])
	}
	if n := int(raw[6])<<16 | int(raw[7])<<8 | int(raw[8]); len(raw) != 9+n {
		t.Fatalf("capture holds %d bytes of a %d-byte hello", len(raw)-9, n)
	}
}

func TestCaptureSplitRecords(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const n = 0x0104 // a length whose low byte overlaps the header's 4
	msg := append([]byte{1, 0, n >> 8, n & 0xff}, make([]byte, n)...)
	record := func(frag []byte) []byte {
		return append([]byte{0x16, 3, 1, byte(len(frag) >> 8), byte(len(frag))}, frag...)
	}
	sent := append(record(msg[:n]), record(msg[n:])...)
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			c.Write(sent)
			c.Close()
		}
	}()
	raw, err := capture(ln)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != len(sent) {
		t.Fatalf("captured %d of %d bytes", len(raw), len(sent))
	}
}

func TestSummary(t *testing.T) {
	b, err := os.ReadFile("../../testdata/browsers/chrome158.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(strings.TrimSpace(string(b)))
	got := summary(raw)
	for _, want := range []string{"1981 bytes\n", "JA3 771,4865-", "JA3 hash ", "JA4 t13d1517h2_"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
}
