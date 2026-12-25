package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	stdtls "crypto/tls"
	"slices"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

func uTestECHConfigList(t *testing.T, publicName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(extensionEncryptedClientHello)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(7)
			b.AddUint16(0x0020)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(1); b.AddUint16(1) })
			b.AddUint8(32)
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
			b.AddUint16(0)
		})
	})
	return b.BytesOrPanic()
}

func echTestSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{GREASE, TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
			TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Extensions: []Extension{
			&GREASEExtension{},
			&SNIExtension{},
			&GREASEECHExtension{CipherSuites: []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}}, PayloadLengths: []uint16{128}},
			&ALPNExtension{Protocols: []string{"h2"}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{pskModeDHE}},
			&KeyShareExtension{Groups: []stdtls.CurveID{stdtls.X25519}},
			&SignatureAlgorithmsExtension{Schemes: []stdtls.SignatureScheme{stdtls.ECDSAWithP256AndSHA256, stdtls.PSSWithSHA256}},
			&SupportedVersionsExtension{Versions: []uint16{GREASE, VersionTLS13, VersionTLS12}},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}},
			&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionBrotli}},
			&ApplicationSettingsExtension{Protocols: []string{"h2"}},
			&SCTExtension{},
			&StatusRequestExtension{},
			&ExtendedMasterSecretExtension{},
			&RenegotiationInfoExtension{},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&SessionTicketExtension{},
			&GREASEExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

// echHellos splits a hello into inner and outer as clientHandshake does.
func echHellos(t *testing.T, configList []byte) (hello, inner *clientHelloMsg) {
	t.Helper()
	return echSpecHellos(t, echTestSpec(), configList)
}

func echSpecHellos(t *testing.T, spec *ClientHelloSpec, configList []byte) (hello, inner *clientHelloMsg) {
	t.Helper()
	c := UClient(nil, &Config{ServerName: "inner.test", EncryptedClientHelloConfigList: configList}, spec)
	hello, _, ech, err := c.makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	hello.pskIdentities = []pskIdentity{{label: []byte("ticket"), obfuscatedTicketAge: 1}}
	hello.pskBinders = [][]byte{make([]byte, 32)}
	if ech == nil {
		return hello, nil
	}
	inner = hello.clone()
	hello.serverName = "public.test"
	hello.random = make([]byte, 32)
	hello.encryptedClientHello, err = generateOuterECHExt(7, 1, 1, make([]byte, 32), make([]byte, 100))
	if err != nil {
		t.Fatal(err)
	}
	return hello, inner
}

func echExtIDs(exts []renderedExt) []uint16 {
	var ids []uint16
	for _, e := range exts {
		id := e.id
		if isGREASEValue(id) {
			id = GREASE
		}
		ids = append(ids, id)
	}
	return ids
}

func helloSessionID(t *testing.T, msg []byte) []byte {
	t.Helper()
	s := cryptobyte.String(msg[4:])
	var sid cryptobyte.String
	if !s.Skip(2+32) || !s.ReadUint8LengthPrefixed(&sid) {
		t.Fatal("malformed hello")
	}
	return sid
}

func normalizeGREASE(in []uint16) []uint16 {
	out := slices.Clone(in)
	for i, v := range out {
		if isGREASEValue(v) {
			out[i] = GREASE
		}
	}
	return out
}

var echCompressed = []uint16{GREASE, extensionALPN, extensionPSKModes, extensionKeyShare, extensionSignatureAlgorithms,
	extensionSupportedCurves, uExtensionCompressCertificate, uExtensionALPS, extensionSCT, extensionStatusRequest, GREASE}

func TestECHCloneKeepsRenderer(t *testing.T) {
	hello, _ := echHellos(t, uTestECHConfigList(t, "public.test"))
	if hello.u == nil || hello.clone().u != hello.u {
		t.Fatal("clone dropped the renderer")
	}
}

func TestECHInnerHello(t *testing.T) {
	outer, inner := echHellos(t, uTestECHConfigList(t, "public.test"))
	raw, err := inner.marshal()
	if err != nil {
		t.Fatal(err)
	}
	exts := parseExts(t, raw)
	want := append([]uint16{extensionServerName, extensionEncryptedClientHello, extensionSupportedVersions}, echCompressed...)
	want = append(want, extensionPreSharedKey)
	if got := echExtIDs(exts); !slices.Equal(got, want) {
		t.Fatalf("inner extensions %#04x, want %#04x", got, want)
	}
	if body := extBody(t, exts, extensionEncryptedClientHello); !bytes.Equal(body, []byte{1}) {
		t.Fatalf("inner ECH body %x", body)
	}
	if got := normalizeGREASE(uint16List(t, extBody(t, exts, extensionSupportedVersions), 1)); !slices.Equal(got, []uint16{GREASE, VersionTLS13}) {
		t.Fatalf("inner versions %#04x", got)
	}
	if got := normalizeGREASE(helloSuites(t, raw)); !slices.Equal(got, []uint16{GREASE, TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384}) {
		t.Fatalf("inner suites %#04x", got)
	}
	outerRaw, err := outer.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(helloSessionID(t, raw), helloSessionID(t, outerRaw)) {
		t.Fatal("inner and outer session IDs differ")
	}
}

func TestECHEncodedInner(t *testing.T) {
	_, inner := echHellos(t, uTestECHConfigList(t, "public.test"))
	raw, err := inner.marshalMsg(true)
	if err != nil {
		t.Fatal(err)
	}
	if sid := helloSessionID(t, raw); len(sid) != 0 {
		t.Fatalf("encoded inner session ID %x", sid)
	}
	exts := parseExts(t, raw)
	want := []uint16{extensionServerName, extensionEncryptedClientHello, extensionSupportedVersions, extensionECHOuterExtensions, extensionPreSharedKey}
	if got := echExtIDs(exts); !slices.Equal(got, want) {
		t.Fatalf("encoded inner extensions %#04x, want %#04x", got, want)
	}
	if got := normalizeGREASE(uint16List(t, extBody(t, exts, extensionECHOuterExtensions), 1)); !slices.Equal(got, echCompressed) {
		t.Fatalf("ech_outer_extensions %#04x, want %#04x", got, echCompressed)
	}
}

func TestECHOuterHello(t *testing.T) {
	outer, _ := echHellos(t, uTestECHConfigList(t, "public.test"))
	raw, err := outer.marshal()
	if err != nil {
		t.Fatal(err)
	}
	exts := parseExts(t, raw)
	var want []uint16
	for _, e := range echTestSpec().Extensions[:len(echTestSpec().Extensions)-1] {
		want = append(want, e.ExtensionID())
	}
	if got := echExtIDs(exts); !slices.Equal(got, want) {
		t.Fatalf("outer extensions %#04x, want %#04x", got, want)
	}
	if body := extBody(t, exts, extensionServerName); !bytes.Contains(body, []byte("public.test")) {
		t.Fatalf("outer SNI %q", body)
	}
	if body := extBody(t, exts, extensionEncryptedClientHello); body[0] != 0 || len(body) < 100 {
		t.Fatalf("outer ECH body %x", body)
	}
	if got := normalizeGREASE(uint16List(t, extBody(t, exts, extensionSupportedVersions), 1)); !slices.Equal(got, []uint16{GREASE, VersionTLS13, VersionTLS12}) {
		t.Fatalf("outer versions %#04x", got)
	}
	if got := helloSuites(t, raw); len(got) != 5 {
		t.Fatalf("outer suites %#04x", got)
	}
}

func TestGREASEECHKeepsPSK(t *testing.T) {
	hello, _ := echHellos(t, nil)
	raw, err := hello.marshal()
	if err != nil {
		t.Fatal(err)
	}
	ids := echExtIDs(parseExts(t, raw))
	if ids[len(ids)-1] != extensionPreSharedKey || slices.Contains(ids, extensionECHOuterExtensions) {
		t.Fatalf("GREASE ECH hello extensions %#04x", ids)
	}
}

func TestECHEarlyData(t *testing.T) {
	spec := echTestSpec()
	n := len(spec.Extensions)
	spec.Extensions = append(spec.Extensions[:n-1:n-1], &EarlyDataExtension{}, spec.Extensions[n-1])
	c := UClient(nil, &Config{ServerName: "inner.test", EncryptedClientHelloConfigList: uTestECHConfigList(t, "public.test")}, spec)
	hello, _, _, err := c.makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	hello.earlyData = true
	hello.pskIdentities = []pskIdentity{{label: []byte("ticket")}}
	hello.pskBinders = [][]byte{make([]byte, 32)}
	inner := hello.clone()
	hello.encryptedClientHello, err = generateOuterECHExt(7, 1, 1, make([]byte, 32), make([]byte, 100))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := inner.marshalMsg(true)
	if err != nil {
		t.Fatal(err)
	}
	ids := echExtIDs(parseExts(t, raw))
	if !slices.Equal(ids[len(ids)-3:], []uint16{extensionEarlyData, extensionECHOuterExtensions, extensionPreSharedKey}) {
		t.Errorf("encoded inner extensions %#04x", ids)
	}
	if raw, err = hello.marshal(); err != nil {
		t.Fatal(err)
	}
	if ids := echExtIDs(parseExts(t, raw)); slices.Contains(ids, extensionEarlyData) {
		t.Errorf("outer offers early data: %#04x", ids)
	}
}

func TestECHOffersNoTLS12Session(t *testing.T) {
	hello, _ := echHellos(t, uTestECHConfigList(t, "public.test"))
	if !slices.Equal(hello.supportedVersions, []uint16{VersionTLS13}) {
		t.Fatalf("versions a cached session is checked against: %#04x", hello.supportedVersions)
	}
}

func TestECHOuterHidesTicket(t *testing.T) {
	outer, _ := echHellos(t, uTestECHConfigList(t, "public.test"))
	outer.sessionTicket = []byte("tls12-ticket")
	raw, err := outer.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if body := extBody(t, parseExts(t, raw), extensionSessionTicket); len(body) != 0 {
		t.Fatalf("outer session_ticket %q", body)
	}
}

func TestECHVersionsAbove13Uncompressed(t *testing.T) {
	spec := echTestSpec()
	for _, e := range spec.Extensions {
		if v, ok := e.(*SupportedVersionsExtension); ok {
			v.Versions = []uint16{GREASE, 0x7f1c, VersionTLS13}
		}
	}
	_, inner := echSpecHellos(t, spec, uTestECHConfigList(t, "public.test"))
	raw, err := inner.marshalMsg(true)
	if err != nil {
		t.Fatal(err)
	}
	exts := parseExts(t, raw)
	if got := normalizeGREASE(uint16List(t, extBody(t, exts, extensionSupportedVersions), 1)); !slices.Equal(got, []uint16{GREASE, VersionTLS13}) {
		t.Fatalf("encoded inner versions %#04x", got)
	}
	if slices.Contains(uint16List(t, extBody(t, exts, extensionECHOuterExtensions), 1), extensionSupportedVersions) {
		t.Fatal("supported_versions compressed though the inner's differs")
	}
}

func TestECHEmptyExtensionNotReferenced(t *testing.T) {
	spec := echTestSpec()
	n := len(spec.Extensions)
	spec.Extensions = append(spec.Extensions[:n-1:n-1], &QUICTransportParametersExtension{}, spec.Extensions[n-1])
	_, inner := echSpecHellos(t, spec, uTestECHConfigList(t, "public.test"))
	raw, err := inner.marshalMsg(true)
	if err != nil {
		t.Fatal(err)
	}
	if got := normalizeGREASE(uint16List(t, extBody(t, parseExts(t, raw), extensionECHOuterExtensions), 1)); !slices.Equal(got, echCompressed) {
		t.Fatalf("ech_outer_extensions %#04x, want %#04x", got, echCompressed)
	}
}
