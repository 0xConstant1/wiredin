package tls

import (
	stdtls "crypto/tls"
	"reflect"
	"testing"
)

func renderWith(t *testing.T, spec *ClientHelloSpec, m *clientHelloMsg) ([]byte, error) {
	t.Helper()
	m.vers = VersionTLS12
	m.random = make([]byte, 32)
	m.cipherSuites = spec.CipherSuites
	m.compressionMethods = []uint8{0}
	m.u = &uState{spec: spec}
	return m.marshal()
}

func TestCookiePosition(t *testing.T) {
	base := []Extension{&ExtendedMasterSecretExtension{}, &SupportedVersionsExtension{Versions: []uint16{VersionTLS13}}}
	psk := &clientHelloMsg{
		cookie:        []byte{9},
		pskIdentities: []pskIdentity{{label: []byte{1}}},
		pskBinders:    [][]byte{make([]byte, 32)},
	}
	for _, c := range []struct {
		name string
		exts []Extension
		m    *clientHelloMsg
		want []uint16
	}{
		{"placed", []Extension{&CookieExtension{}, base[0], base[1]}, &clientHelloMsg{cookie: []byte{9}}, []uint16{44, 23, 43}},
		{"last", base, &clientHelloMsg{cookie: []byte{9}}, []uint16{23, 43, 44}},
		{"before psk", append(append([]Extension{}, base...), &PreSharedKeyExtension{}), psk, []uint16{23, 43, 44, 41}},
		{"none", []Extension{&CookieExtension{}, base[0]}, &clientHelloMsg{}, []uint16{23}},
	} {
		spec := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, Extensions: c.exts}
		msg, err := renderWith(t, spec, c.m)
		if err != nil {
			t.Fatal(err)
		}
		if got := extIDs(parseExts(t, msg)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: ids = %v, want %v", c.name, got, c.want)
		}
	}
	// Binder truncation still lands on the binders with a cookie present.
	spec := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, Extensions: append(append([]Extension{}, base...), &PreSharedKeyExtension{})}
	full, _ := renderWith(t, spec, psk)
	without, err := psk.marshalWithoutBinders()
	if err != nil || len(full)-len(without) != 2+1+32 {
		t.Fatalf("binders cut at %d of %d: %v", len(without), len(full), err)
	}
}

func TestRenderOversizedExtension(t *testing.T) {
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
		Extensions:   []Extension{&GenericExtension{ID: 0xfe00, Data: make([]byte, 70000)}},
	}
	if _, err := renderWith(t, spec, &clientHelloMsg{}); err == nil {
		t.Fatal("oversized extension rendered without an error")
	}
}

func TestValidateReviewRules(t *testing.T) {
	for name, s := range map[string]*ClientHelloSpec{
		"duplicate share": {CipherSuites: []uint16{1}, Extensions: []Extension{
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519}},
			&KeyShareExtension{Groups: []stdtls.CurveID{stdtls.X25519, stdtls.X25519}},
		}},
		"grease versions": {CipherSuites: []uint16{1}, Extensions: []Extension{
			&SupportedVersionsExtension{Versions: []uint16{0x0a0a}},
		}},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
