package tls

import (
	stdtls "crypto/tls"
	"strings"
	"testing"
)

type bareExtension struct{}

func (bareExtension) ExtensionID() uint16 { return 0xfe02 }

func validSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
		Extensions: []Extension{
			&SNIExtension{},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519}},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13, VersionTLS12}},
			&KeyShareExtension{Groups: []stdtls.CurveID{stdtls.X25519}},
			&PaddingExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

func TestValidate(t *testing.T) {
	if err := validSpec().Validate(); err != nil {
		t.Fatalf("valid spec: %v", err)
	}
	cases := []struct {
		name string
		edit func(s *ClientHelloSpec)
		want string
	}{
		{"unknown", func(s *ClientHelloSpec) { s.Extensions = append(s.Extensions[:1], bareExtension{}) }, "bareExtension"},
		{"duplicate", func(s *ClientHelloSpec) {
			s.Extensions = append([]Extension{&GenericExtension{ID: 0}}, s.Extensions...)
		}, "SNIExtension"},
		{"padding twice", func(s *ClientHelloSpec) {
			s.Extensions = append([]Extension{&PaddingExtension{}}, s.Extensions...)
		}, "PaddingExtension"},
		{"psk not last", func(s *ClientHelloSpec) {
			s.Extensions = append(s.Extensions, &ExtendedMasterSecretExtension{})
		}, "PreSharedKeyExtension"},
		{"share not offered", func(s *ClientHelloSpec) {
			s.Extensions[3] = &KeyShareExtension{Groups: []stdtls.CurveID{stdtls.CurveP256}}
		}, "KeyShareExtension"},
		{"no suites", func(s *ClientHelloSpec) { s.CipherSuites = nil }, "CipherSuites"},
		{"generic GREASE id", func(s *ClientHelloSpec) {
			s.Extensions = append([]Extension{&GenericExtension{ID: 0x1a1a}}, s.Extensions...)
		}, "GREASEExtension"},
		{"odd ALPS code point", func(s *ClientHelloSpec) {
			s.Extensions = append([]Extension{&ApplicationSettingsExtension{CodePoint: 17600}}, s.Extensions...)
		}, "code point"},
	}
	for _, c := range cases {
		s := validSpec()
		c.edit(s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want mention of %s", c.name, err, c.want)
		}
	}
}

func TestVersions(t *testing.T) {
	min, max := validSpec().versions()
	if min != VersionTLS12 || max != VersionTLS13 {
		t.Errorf("versions = %x..%x", min, max)
	}
	min, max = (&ClientHelloSpec{}).versions()
	if min != VersionTLS10 || max != VersionTLS12 {
		t.Errorf("default versions = %x..%x", min, max)
	}
}
