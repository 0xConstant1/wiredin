package wiredin

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

type rawExt struct {
	id   uint16
	body []byte
}

// rawHello builds a bare ClientHello message from wire values.
func rawHello(suites []uint16, exts []rawExt) []byte {
	var b cryptobyte.Builder
	b.AddUint8(1)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(make([]byte, 32))
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, s := range suites {
				b.AddUint16(s)
			}
		})
		b.AddUint8(1)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, e := range exts {
				b.AddUint16(e.id)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.body) })
			}
		})
	})
	return b.BytesOrPanic()
}

func u16s(prefix int, vs ...uint16) []byte {
	var b []byte
	for _, v := range vs {
		b = append(b, byte(v>>8), byte(v))
	}
	switch prefix {
	case 1:
		return append([]byte{byte(len(b))}, b...)
	case 2:
		return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...)
	}
	return b
}

func TestJA3(t *testing.T) {
	raw := readCapture(t, "chrome158.hex")
	want := "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," +
		"18-17613-43-35-0-51-11-45-65037-23-27-10-13-65281-5-51764-16,4588-29-23-24,0"
	got, err := JA3(raw)
	if err != nil || got != want {
		t.Errorf("JA3 = %q, %v\nwant %q", got, err, want)
	}
	sum := md5.Sum([]byte(want))
	if h, err := JA3Hash(raw); err != nil || h != hex.EncodeToString(sum[:]) {
		t.Errorf("JA3Hash = %q, %v", h, err)
	}
}

// TestJA4Vectors reproduces the worked example in FoxIO's JA4 technical
// details (github.com/FoxIO-LLC/ja4, technical_details/JA4.md): JA4
// t13d1516h2_8daaf6152771_e5627efa2ab1 from ciphers
// 1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035,
// extensions 001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,
// ff01,000b,000a,0015 and signature algorithms
// 0403,0804,0401,0503,0805,0501,0806,0601; and 6d807ffa2a79 for the same
// extensions without signature algorithms.
func TestJA4Vectors(t *testing.T) {
	suites := []uint16{0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	alpn := []byte{0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	exts := func(sigalgs bool) []rawExt {
		out := []rawExt{{0x1a1a, nil}}
		for _, id := range []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015} {
			e := rawExt{id: id}
			switch id {
			case 0x0010:
				e.body = alpn
			case 0x002b:
				e.body = u16s(1, 0x2a2a, 0x0304, 0x0303)
			case 0x000d:
				if !sigalgs {
					continue
				}
				e.body = u16s(2, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
			}
			out = append(out, e)
		}
		return out
	}
	if got, err := JA4(rawHello(suites, exts(true))); err != nil || got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Errorf("JA4 = %q, %v", got, err)
	}
	// FoxIO's 6d807ffa2a79 hashes the same extensions with no signature
	// algorithms after them.
	noSig := exts(true)
	for i := range noSig {
		if noSig[i].id == 0x000d {
			noSig[i].body = u16s(2)
		}
	}
	if got, err := JA4(rawHello(suites, noSig)); err != nil || !strings.HasSuffix(got, "_6d807ffa2a79") {
		t.Errorf("JA4 without signature algorithms = %q, %v", got, err)
	}
}

func TestJA4Captures(t *testing.T) {
	for name, want := range map[string]string{
		"chrome158.hex":  "t13d1517h2_",
		"edge158.hex":    "t13d1516h2_",
		"firefox161.hex": "t13d1517h2_",
	} {
		raw := readCapture(t, name)
		got, err := JA4(raw)
		if err != nil || !strings.HasPrefix(got, want) || len(got) != 36 {
			t.Errorf("%s: JA4 = %q, %v, want prefix %q", name, got, err, want)
		}
		b, _ := os.ReadFile("testdata/browsers/" + name)
		rec, _ := hex.DecodeString(strings.TrimSpace(string(b)))
		if r, err := JA4(rec); err != nil || r != got {
			t.Errorf("%s: JA4 of records %q, %v, of message %q", name, r, err, got)
		}
	}
}

func TestJA4QUIC(t *testing.T) {
	raw := rawHello([]uint16{0x1301}, []rawExt{{0x002b, u16s(1, 0x0304)}, {0x0039, []byte{1, 2}}})
	if got, err := JA4(raw); err != nil || !strings.HasPrefix(got, "q13i0102") {
		t.Errorf("JA4 = %q, %v", got, err)
	}
}

func TestFingerprintMalformed(t *testing.T) {
	for _, raw := range [][]byte{nil, {1, 0, 0, 4, 3, 3}, {0x16, 3, 1, 0, 9, 1}} {
		if _, err := JA4(raw); err == nil {
			t.Errorf("JA4(%x) succeeded", raw)
		}
		if _, err := JA3(raw); err == nil {
			t.Errorf("JA3(%x) succeeded", raw)
		}
	}
}

// The ALPN examples in FoxIO's JA4 technical details.
func TestJA4ALPN(t *testing.T) {
	for _, c := range []struct {
		value []byte
		want  string
	}{
		{[]byte("h2"), "h2"}, {[]byte("http/1.1"), "h1"}, {[]byte("x"), "xx"},
		{[]byte{0xab}, "ab"}, {[]byte{0x20}, "20"}, {[]byte{0xab, 0xcd}, "ad"}, {[]byte{0x20, 0x61}, "21"},
		{[]byte{0x30, 0xab}, "3b"}, {[]byte{0x61, 0x20}, "60"}, {[]byte{0x30, 0x31, 0xab, 0xcd}, "3d"},
		{[]byte{0x30, 0xab, 0xcd, 0x31}, "01"}, {nil, "00"},
	} {
		exts := []rawExt{{0x0010, append([]byte{0, byte(len(c.value) + 1), byte(len(c.value))}, c.value...)}}
		got, err := JA4(rawHello([]uint16{0x1301}, exts))
		if err != nil || got[8:10] != c.want {
			t.Errorf("ALPN %x: JA4 %q, %v, want %q", c.value, got, err, c.want)
		}
	}
}
