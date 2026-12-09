package wiredin

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func captureSpecs(t *testing.T) map[string]*ClientHelloSpec {
	t.Helper()
	files, _ := filepath.Glob("testdata/browsers/*.hex")
	more, _ := filepath.Glob("testdata/stacks/*.hex")
	out := map[string]*ClientHelloSpec{}
	for _, f := range append(files, more...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		s, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[filepath.Base(f)] = s
	}
	if len(out) < 8 {
		t.Fatalf("%d captures", len(out))
	}
	return out
}

// everyExtensionSpec uses every extension type the JSON format knows.
func everyExtensionSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites:       []uint16{GREASE, tls.TLS_AES_128_GCM_SHA256, 0xc008, 0x00ff},
		CompressionMethods: []uint8{0},
		Extensions: []Extension{
			&GREASEExtension{},
			&SNIExtension{},
			&StatusRequestExtension{},
			&SupportedCurvesExtension{Curves: []tls.CurveID{tls.CurveID(GREASE), tls.X25519MLKEM768, tls.X25519, 0x0100, 0x7777}},
			&SupportedPointsExtension{Formats: []uint8{0, 1}},
			&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{tls.SignatureScheme(GREASE), tls.ECDSAWithP256AndSHA256, 0x0904}},
			&SignatureAlgorithmsCertExtension{Schemes: []tls.SignatureScheme{tls.PSSWithSHA256}},
			&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
			&ApplicationSettingsExtension{CodePoint: 17513, Protocols: []string{"h2"}, Settings: map[string][]byte{"h2": {1, 2}}},
			&ExtendedMasterSecretExtension{},
			&SessionTicketExtension{},
			&SupportedVersionsExtension{Versions: []uint16{GREASE, tls.VersionTLS13, tls.VersionTLS12}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&KeyShareExtension{Groups: []tls.CurveID{tls.CurveID(GREASE), tls.X25519MLKEM768}},
			&RenegotiationInfoExtension{},
			&EncryptThenMACExtension{},
			&PostHandshakeAuthExtension{},
			&SCTExtension{},
			&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionBrotli, CertCompressionZstd}},
			&GREASEECHExtension{CipherSuites: []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}, {KDF: 1, AEAD: 3}}, PayloadLengths: []uint16{128, 160}},
			&QUICTransportParametersExtension{},
			&EarlyDataExtension{},
			&CookieExtension{},
			&PaddingExtension{},
			&GenericExtension{ID: 0xca34, Data: []byte{1, 2, 3}},
			&GREASEExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

func TestJSONRoundTrip(t *testing.T) {
	specs := captureSpecs(t)
	specs["every extension"] = everyExtensionSpec()
	specs["chrome-like"] = chromeLikeProfile().Spec()
	for name, s := range specs {
		b, err := MarshalSpecJSON(s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := UnmarshalSpecJSON(b)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
		if !reflect.DeepEqual(got, s) {
			t.Errorf("%s: round trip\n%#v\nwant\n%#v\njson %s", name, got, s, b)
		}
	}
}

func TestJSONNames(t *testing.T) {
	b, err := MarshalSpecJSON(everyExtensionSpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"version":1`, `"TLS_AES_128_GCM_SHA256"`, `"X25519MLKEM768"`, `"server_name"`,
		`"GREASE"`, `"0x7777"`, `"trust_anchors"`, `"ecdsa_secp256r1_sha256"`, `"brotli"`, `"TLS 1.3"`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("JSON lacks %s:\n%s", want, b)
		}
	}
}

func TestProfileJSON(t *testing.T) {
	p := Profile{Name: "test", Spec: everyExtensionSpec, Stack: SunJSSE25()}
	p.Stack.Resumption = ResumeNever
	b, err := MarshalProfileJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalProfileJSON(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if got.Name != "test" || !reflect.DeepEqual(got.Stack, p.Stack) {
		t.Errorf("profile %q stack %#v, want %#v", got.Name, got.Stack, p.Stack)
	}
	a, c := got.Spec(), got.Spec()
	if a == c || !reflect.DeepEqual(a, everyExtensionSpec()) || !reflect.DeepEqual(a, c) {
		t.Error("Spec does not return equal fresh copies of the spec")
	}
}

func TestJSONErrors(t *testing.T) {
	for _, c := range []struct{ json, want string }{
		{`{"version":2,"cipher_suites":["TLS_AES_128_GCM_SHA256"],"extensions":[]}`, "version 2"},
		{`{"version":1,"cipher_suites":["TLS_NOPE"],"extensions":[]}`, "TLS_NOPE"},
		{`{"version":1,"cipher_suites":["TLS_AES_128_GCM_SHA256"],"extensions":[{"name":"supported_groups","groups":["curve9"]}]}`, "curve9"},
		{`{"version":1,"cipher_suites":["TLS_AES_128_GCM_SHA256"],"extensions":[{"name":"frobnicate"}]}`, "frobnicate"},
		{`{"version":1,"cipher_suites":["TLS_AES_128_GCM_SHA256"],"extensions":[{"name":"server_name","bogus":1}]}`, "bogus"},
		{`{"version":1,"cipher_suites":["TLS_AES_128_GCM_SHA256"],"extensions":[{"name":"key_share","groups":["x25519"]}]}`, "does not offer"},
		{`{"version":1,"cipher_suites":["TLS_AES_128_GCM_SHA256"],"extensions":[]} {}`, "after"},
	} {
		_, err := UnmarshalSpecJSON([]byte(c.json))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", c.json, err, c.want)
		}
	}
}

func TestJSONMarshalErrors(t *testing.T) {
	if _, err := MarshalSpecJSON(nil); err == nil {
		t.Error("nil spec marshalled")
	}
	if _, err := MarshalProfileJSON(Profile{Spec: func() *ClientHelloSpec { return nil }}); err == nil {
		t.Error("profile with a nil spec marshalled")
	}
	bad := &ClientHelloSpec{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, Extensions: []Extension{
		&ALPNExtension{Protocols: []string{"\xff"}},
	}}
	if _, err := MarshalSpecJSON(bad); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("non-UTF-8 ALPN: err = %v", err)
	}
	wired := &ClientHelloSpec{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, Extensions: []Extension{
		&GenericExtension{ID: 5, Data: []byte{1, 0, 0, 0, 0}},
	}}
	if _, err := MarshalSpecJSON(wired); err == nil {
		t.Error("generic extension with a wired ID marshalled")
	}
}

func TestJSONALPSCodePoints(t *testing.T) {
	for _, cp := range []uint16{0, 17513, 17613} {
		s := &ClientHelloSpec{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, Extensions: []Extension{
			&ALPNExtension{Protocols: []string{"h2"}},
			&ApplicationSettingsExtension{CodePoint: cp, Protocols: []string{"h2"}},
		}}
		j, err := MarshalSpecJSON(s)
		if err != nil {
			t.Fatal(err)
		}
		got, err := UnmarshalSpecJSON(j)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, s) {
			t.Errorf("code point %d: %s read back as %+v", cp, j, got.Extensions[1])
		}
	}
}

func TestSpecJSONShuffle(t *testing.T) {
	b, err := MarshalSpecJSON(Chrome().Spec())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"shuffle_extensions":true`) {
		t.Fatalf("no shuffle_extensions in %s", b)
	}
	s, err := UnmarshalSpecJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !s.ShuffleExtensions {
		t.Error("shuffle_extensions lost in the round trip")
	}
}
