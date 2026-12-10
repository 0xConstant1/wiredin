package tls

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func readHex(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// helloMsg strips a record header if raw has one.
func helloMsg(raw []byte) []byte {
	if len(raw) > 5 && raw[0] == byte(recordTypeHandshake) {
		return raw[5:]
	}
	return raw
}

// checkReparse renders spec for the server name msg carries and checks that
// the result has msg's length, extension order (GREASE normalized) and
// parses to the same spec.
func checkReparse(t *testing.T, msg []byte) {
	t.Helper()
	spec, err := ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	var m clientHelloMsg
	if !m.unmarshal(msg) {
		t.Fatal("malformed capture")
	}
	name := m.serverName
	if name == "" {
		name = "tlsprobe" // a name without a dot, which SunJSSE leaves out of SNI
	}
	got := captureHello(t, specClient(&Config{ServerName: name}, spec))
	if len(got) != len(msg) {
		t.Errorf("rendered %d bytes, captured %d", len(got), len(msg))
	}
	if g, w := echExtIDs(parseExts(t, got)), echExtIDs(parseExts(t, msg)); !slices.Equal(g, w) {
		t.Errorf("rendered extensions %d, captured %d", g, w)
	}
	again, err := ParseClientHello(got)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, spec) {
		t.Errorf("rendered hello parses to\n%#v\nwant\n%#v", again, spec)
	}
}

func TestParseCaptures(t *testing.T) {
	files, _ := filepath.Glob("../../testdata/browsers/*.hex")
	if len(files) == 0 {
		t.Fatal("no captures")
	}
	for _, f := range files {
		if strings.HasSuffix(f, "-quic.hex") {
			continue // TCP renders no transport parameters; the QUIC preset test covers it
		}
		t.Run(filepath.Base(f), func(t *testing.T) { checkReparse(t, helloMsg(readHex(t, f))) })
	}
}

// TestParseStacks reparses the .NET, OkHttp, Python, OpenSSL and curl hellos
// the conformance lab captured and the Android one.
func TestParseStacks(t *testing.T) {
	files, _ := filepath.Glob("../../testdata/stacks/*.hex")
	if len(files) < 5 {
		t.Fatalf("%d captures", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) { checkReparse(t, helloMsg(readHex(t, f))) })
	}
}

// TestParseResumed checks that the lab's resumed hellos parse with
// pre_shared_key last, as RFC 8446 requires, and otherwise offer the
// extensions of the client's first hello, but ALPN, which .NET drops for an
// origin that answered without h2.
func TestParseResumed(t *testing.T) {
	files, _ := filepath.Glob("../../testdata/stacks/resumed/*.hex")
	if len(files) < 2 {
		t.Fatalf("%d captures", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			resumed, err := ParseClientHello(helloMsg(readHex(t, f)))
			if err != nil {
				t.Fatal(err)
			}
			first, err := ParseClientHello(helloMsg(readHex(t, filepath.Join(filepath.Dir(f), "..", filepath.Base(f)))))
			if err != nil {
				t.Fatal(err)
			}
			n := len(resumed.Extensions)
			if _, ok := resumed.Extensions[n-1].(*PreSharedKeyExtension); !ok {
				t.Fatalf("last extension is %T", resumed.Extensions[n-1])
			}
			ids := func(exts []Extension) (out []uint16) {
				for _, e := range exts {
					if _, ok := e.(*ALPNExtension); !ok {
						out = append(out, e.ExtensionID())
					}
				}
				return out
			}
			if got, want := ids(resumed.Extensions[:n-1]), ids(first.Extensions); !slices.Equal(got, want) {
				t.Errorf("resumed hello offers %v before pre_shared_key, first hello %v", got, want)
			}
		})
	}
}

// TestParseKeyReuse checks that parsing tells Firefox's reused X25519 key
// from the separate keys of every other capture.
func TestParseKeyReuse(t *testing.T) {
	files, _ := filepath.Glob("../../testdata/*/*.hex")
	for _, f := range files {
		spec, err := ParseClientHello(helloMsg(readHex(t, f)))
		if err != nil {
			t.Fatal(f, err)
		}
		for _, e := range spec.Extensions {
			if ks, ok := e.(*KeyShareExtension); ok {
				if want := strings.Contains(f, "firefox"); ks.ReuseX25519 != want {
					t.Errorf("%s: ReuseX25519 = %v", filepath.Base(f), ks.ReuseX25519)
				}
			}
		}
	}
}

func TestParseGREASE(t *testing.T) {
	spec, err := ParseClientHello(readHex(t, "../../testdata/browsers/chrome158.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if spec.CipherSuites[0] != GREASE {
		t.Errorf("first suite %#04x", spec.CipherSuites[0])
	}
	if _, ok := spec.Extensions[0].(*GREASEExtension); !ok {
		t.Errorf("first extension %T", spec.Extensions[0])
	}
}

func TestParseMalformed(t *testing.T) {
	msg := helloMsg(readHex(t, "../../testdata/browsers/firefox161.hex"))
	exts := parseExts(t, msg)
	extsStart := len(msg) - 2
	for _, e := range exts {
		extsStart -= 4 + len(e.body)
	}
	with := func(extra []byte) []byte {
		out := slices.Clone(msg[:extsStart])
		n := len(msg) - extsStart - 2 + len(extra)
		out = append(out, byte(n>>8), byte(n))
		out = append(out, msg[extsStart+2:]...)
		out = append(out, extra...)
		l := len(out) - 4
		out[1], out[2], out[3] = byte(l>>16), byte(l>>8), byte(l)
		return out
	}
	for name, raw := range map[string][]byte{
		"empty":            nil,
		"truncated":        msg[:len(msg)/2],
		"record truncated": append([]byte{22, 3, 1, 0x10, 0}, msg[:100]...),
		"not a hello":      append([]byte{2}, msg[1:]...),
		"duplicate":        with([]byte{0, 23, 0, 0}),
		"foreign body":     with([]byte{0, 22, 0, 1, 2}),
		"bad alps":         with([]byte{0x44, 0x69, 0, 1, 2}),
	} {
		if _, err := ParseClientHello(raw); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := ParseClientHello(with(nil)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// TestParseUnreproducibleFields: a legacy version no spec sends is refused;
// an empty session ID and padding BoringSSL's rule does not give are kept.
func TestParseUnreproducibleFields(t *testing.T) {
	msg := helloMsg(readHex(t, "../../testdata/browsers/firefox161.hex"))
	relen := func(out []byte) []byte {
		l := len(out) - 4
		out[1], out[2], out[3] = byte(l>>16), byte(l>>8), byte(l)
		return out
	}
	oldVersion := slices.Clone(msg)
	oldVersion[5] = 0x01
	noSID := relen(append(append(slices.Clone(msg[:38]), 0), msg[39+32:]...))
	exts := parseExts(t, msg)
	extsStart := len(msg) - 2
	for _, e := range exts {
		extsStart -= 4 + len(e.body)
	}
	padded := slices.Clone(msg)
	n := len(msg) - extsStart - 2 + 7
	padded[extsStart], padded[extsStart+1] = byte(n>>8), byte(n)
	emptyPad := relen(append(slices.Clone(padded), 0, 21, 0, 0))
	padded = relen(append(padded, 0, 21, 0, 3, 0, 0, 0))
	emptyPad[extsStart], emptyPad[extsStart+1] = byte((n-3)>>8), byte(n-3)
	for name, raw := range map[string][]byte{"legacy version": oldVersion, "empty padding": emptyPad} {
		if _, err := ParseClientHello(raw); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if spec, err := ParseClientHello(noSID); err != nil || !spec.NoSessionID {
		t.Errorf("empty session ID: NoSessionID not set (%v)", err)
	}
	spec, err := ParseClientHello(padded)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := spec.Extensions[len(spec.Extensions)-1].(*PaddingExtension); !ok || p.Length != 3 {
		t.Errorf("3 bytes of padding parsed as %#v", spec.Extensions[len(spec.Extensions)-1])
	}
}

// TestParseFixedPaddingAndNoSessionID: a hello whose padding BoringSSL's
// rule does not give, or with no session ID, parses to a spec that sends it.
func TestParseFixedPaddingAndNoSessionID(t *testing.T) {
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Extensions:   []Extension{&SNIExtension{}, &PaddingExtension{Length: 77}},
		NoSessionID:  true,
	}
	msg := captureHello(t, specClient(&Config{ServerName: "x", MaxVersion: VersionTLS12}, spec))
	got, err := ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NoSessionID {
		t.Error("NoSessionID not parsed")
	}
	if p, ok := got.Extensions[len(got.Extensions)-1].(*PaddingExtension); !ok || p.Length != 77 {
		t.Errorf("padding parsed as %#v", got.Extensions[len(got.Extensions)-1])
	}
	again := captureHello(t, specClient(&Config{ServerName: "x", MaxVersion: VersionTLS12}, got))
	if len(again) != len(msg) {
		t.Errorf("the parsed spec renders %d bytes, the hello is %d", len(again), len(msg))
	}
}
