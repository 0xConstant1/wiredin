package tls

import (
	stdtls "crypto/tls"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

func greaseSpec() *ClientHelloSpec {
	g := stdtls.CurveID(GREASE)
	return &ClientHelloSpec{
		CipherSuites: []uint16{GREASE, TLS_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Extensions: []Extension{
			&GREASEExtension{},
			&SNIExtension{},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{g, stdtls.X25519, stdtls.CurveP256}},
			&SignatureAlgorithmsExtension{Schemes: []stdtls.SignatureScheme{
				stdtls.SignatureScheme(GREASE), stdtls.ECDSAWithP256AndSHA256, stdtls.PSSWithSHA256,
			}},
			&SupportedVersionsExtension{Versions: []uint16{GREASE, VersionTLS13, VersionTLS12}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{pskModeDHE}},
			&KeyShareExtension{Groups: []stdtls.CurveID{g, stdtls.X25519}},
			&GREASEExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

func helloSuites(t *testing.T, msg []byte) []uint16 {
	t.Helper()
	s := cryptobyte.String(msg[4:])
	var sid, suites cryptobyte.String
	if !s.Skip(2+32) || !s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16LengthPrefixed(&suites) {
		t.Fatal("malformed hello")
	}
	var out []uint16
	for !suites.Empty() {
		var v uint16
		suites.ReadUint16(&v)
		out = append(out, v)
	}
	return out
}

func extBody(t *testing.T, exts []renderedExt, id uint16) []byte {
	t.Helper()
	for _, e := range exts {
		if e.id == id {
			return e.body
		}
	}
	t.Fatalf("no extension %#04x", id)
	return nil
}

func uint16List(t *testing.T, body []byte, lenBytes int) []uint16 {
	t.Helper()
	s := cryptobyte.String(body)
	var l cryptobyte.String
	if (lenBytes == 1 && !s.ReadUint8LengthPrefixed(&l)) || (lenBytes == 2 && !s.ReadUint16LengthPrefixed(&l)) {
		t.Fatal("malformed list")
	}
	var out []uint16
	for !l.Empty() {
		var v uint16
		l.ReadUint16(&v)
		out = append(out, v)
	}
	return out
}

func captureGREASE(t *testing.T, spec *ClientHelloSpec) ([]uint16, []renderedExt) {
	t.Helper()
	msg := captureHello(t, specClient(&Config{ServerName: "example.com"}, spec))
	return helloSuites(t, msg), parseExts(t, msg)
}

func TestGREASEValues(t *testing.T) {
	suites, exts := captureGREASE(t, greaseSpec())
	if !isGREASEValue(suites[0]) {
		t.Fatalf("cipher suites %x", suites)
	}
	first, last := exts[0], exts[len(exts)-1]
	if !isGREASEValue(first.id) || len(first.body) != 0 {
		t.Fatalf("first extension %#04x %x", first.id, first.body)
	}
	if !isGREASEValue(last.id) || string(last.body) != "\x00" || last.id == first.id {
		t.Fatalf("last extension %#04x %x (first %#04x)", last.id, last.body, first.id)
	}
	curves := uint16List(t, extBody(t, exts, extensionSupportedCurves), 2)
	if !isGREASEValue(curves[0]) {
		t.Fatalf("curves %x", curves)
	}
	if v := uint16List(t, extBody(t, exts, extensionSupportedVersions), 1); !isGREASEValue(v[0]) {
		t.Fatalf("versions %x", v)
	}
	if v := uint16List(t, extBody(t, exts, extensionSignatureAlgorithms), 2); !isGREASEValue(v[0]) {
		t.Fatalf("sigalgs %x", v)
	}
	s := cryptobyte.String(extBody(t, exts, extensionKeyShare))
	var shares, data cryptobyte.String
	var group uint16
	if !s.ReadUint16LengthPrefixed(&shares) || !shares.ReadUint16(&group) || !shares.ReadUint16LengthPrefixed(&data) {
		t.Fatal("malformed key_share")
	}
	if group != curves[0] || string(data) != "\x00" {
		t.Fatalf("GREASE key share %#04x %x, curve %#04x", group, []byte(data), curves[0])
	}
}

func TestGREASEPerConnection(t *testing.T) {
	spec := greaseSpec()
	ciphers, ext1 := map[uint16]bool{}, map[uint16]bool{}
	for range 30 {
		suites, exts := captureGREASE(t, spec)
		ciphers[suites[0]] = true
		ext1[exts[0].id] = true
	}
	if len(ciphers) < 2 || len(ext1) < 2 {
		t.Fatalf("GREASE not drawn per connection: ciphers %v, ext1 %v", ciphers, ext1)
	}
}

func TestGREASESpecShared(t *testing.T) {
	p := testpeer.Start(t, nil)
	spec, before := greaseSpec(), greaseSpec()
	for range 5 {
		echo(t, dialPeer(t, p, peerConfig(p, spec), spec))
	}
	if !reflect.DeepEqual(spec, before) {
		t.Fatal("rendering wrote to the spec")
	}
}

func TestShuffleChromeExtensions(t *testing.T) {
	g1, g2, pad, psk := &GREASEExtension{}, &GREASEExtension{}, &PaddingExtension{}, &PreSharedKeyExtension{}
	in := []Extension{g1}
	for i := range 11 {
		in = append(in, &GenericExtension{ID: uint16(100 + i)})
	}
	in = append(in, g2, pad, psk)
	orig := slices.Clone(in)
	orders := map[string]bool{}
	for range 20 {
		out := ShuffleChromeExtensions(in)
		if !slices.Equal(in, orig) {
			t.Fatal("input changed")
		}
		if len(out) != len(in) || out[0] != g1 || out[12] != g2 || out[13] != pad || out[14] != psk {
			t.Fatalf("fixed extensions moved: %v", out)
		}
		var ids []string
		for _, e := range out[1:12] {
			if !slices.Contains(in[1:12], e) {
				t.Fatalf("%v is not from the input", e)
			}
			ids = append(ids, fmt.Sprint(e.ExtensionID()))
		}
		orders[strings.Join(ids, ",")] = true
	}
	if len(orders) < 2 {
		t.Fatal("no shuffling")
	}
}

func TestValidateGREASE(t *testing.T) {
	spec := greaseSpec()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	spec.Extensions = append([]Extension{&GREASEExtension{}}, spec.Extensions...)
	if err := spec.Validate(); err == nil || err.Error() != "tls: spec has more than two GREASE extensions" {
		t.Fatalf("three GREASE extensions: %v", err)
	}
}
