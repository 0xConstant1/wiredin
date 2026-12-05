package tls

import (
	stdtls "crypto/tls"
	"reflect"
	"strings"
	"testing"
)

func renderWith(t *testing.T, stack Stack, spec *ClientHelloSpec, m *clientHelloMsg) ([]byte, error) {
	t.Helper()
	m.vers = VersionTLS12
	m.random = make([]byte, 32)
	m.cipherSuites = spec.CipherSuites
	m.compressionMethods = []uint8{0}
	m.u = &uState{spec: spec, stack: stack}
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
		msg, err := renderWith(t, Stack{}, spec, c.m)
		if err != nil {
			t.Fatal(err)
		}
		if got := extIDs(parseExts(t, msg)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: ids = %v, want %v", c.name, got, c.want)
		}
	}
	// A stack places the cookie after its extension when the spec does not.
	sv, ks, ems := &SupportedVersionsExtension{Versions: []uint16{VersionTLS13}}, &KeyShareExtension{}, &ExtendedMasterSecretExtension{}
	for _, c := range []struct {
		name  string
		stack Stack
		exts  []Extension
		m     *clientHelloMsg
		want  []uint16
	}{
		{"OpenSSL3", OpenSSL3(), []Extension{sv, ks, ems}, &clientHelloMsg{cookie: []byte{9}}, []uint16{43, 51, 44, 23}},
		{"SunJSSE25", SunJSSE25(), []Extension{sv, ks, &PreSharedKeyExtension{}}, psk, []uint16{43, 44, 51, 41}},
		{"OpenSSL3 without key_share", OpenSSL3(), []Extension{ems, sv}, &clientHelloMsg{cookie: []byte{9}}, []uint16{23, 43, 44}},
		{"spec wins", OpenSSL3(), []Extension{ks, ems, &CookieExtension{}}, &clientHelloMsg{cookie: []byte{9}}, []uint16{51, 23, 44}},
	} {
		spec := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, Extensions: c.exts}
		msg, err := renderWith(t, c.stack, spec, c.m)
		if err != nil {
			t.Fatal(err)
		}
		if got := extIDs(parseExts(t, msg)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: ids = %v, want %v", c.name, got, c.want)
		}
	}
	// Binder truncation still lands on the binders with a cookie present.
	spec := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, Extensions: append(append([]Extension{}, base...), &PreSharedKeyExtension{})}
	full, _ := renderWith(t, Stack{}, spec, psk)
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
	if _, err := renderWith(t, Stack{}, spec, &clientHelloMsg{}); err == nil {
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

func TestValidateMinorRules(t *testing.T) {
	for name, c := range map[string]struct {
		s    *ClientHelloSpec
		want string
	}{
		"empty shares on 1.3": {&ClientHelloSpec{CipherSuites: []uint16{1}, Extensions: []Extension{
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&KeyShareExtension{},
		}}, "KeyShareExtension"},
		"generic alpn": {&ClientHelloSpec{CipherSuites: []uint16{1}, Extensions: []Extension{
			&GenericExtension{ID: extensionALPN, Data: []byte{0, 3, 2, 'h', '2'}},
		}}, "ALPNExtension"},
	} {
		if err := c.s.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	tls12 := &ClientHelloSpec{CipherSuites: []uint16{1}, Extensions: []Extension{&KeyShareExtension{}}}
	if err := tls12.Validate(); err != nil {
		t.Errorf("empty shares without TLS 1.3: %v", err)
	}
}
