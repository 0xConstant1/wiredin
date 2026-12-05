package tls

import (
	stdtls "crypto/tls"
	"testing"
)

func withSchemes(s *ClientHelloSpec, schemes ...stdtls.SignatureScheme) *ClientHelloSpec {
	for i, e := range s.Extensions {
		if _, ok := e.(*SignatureAlgorithmsExtension); ok {
			s.Extensions[i] = &SignatureAlgorithmsExtension{Schemes: schemes}
		}
	}
	return s
}

func withCurves(s *ClientHelloSpec, curves ...stdtls.CurveID) *ClientHelloSpec {
	for i, e := range s.Extensions {
		if _, ok := e.(*SupportedCurvesExtension); ok {
			s.Extensions[i] = &SupportedCurvesExtension{Curves: curves}
		}
	}
	return s
}

var extraSchemeCases = []struct {
	name   string
	key    []string
	scheme stdtls.SignatureScheme
}{
	{"ed448", []string{"-newkey", "ed448"}, 0x0808},
	{"brainpoolP256r1", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:brainpoolP256r1"}, 0x081a},
	{"brainpoolP384r1", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:brainpoolP384r1"}, 0x081b},
	{"brainpoolP512r1", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:brainpoolP512r1"}, 0x081c},
	{"rsa-pss", []string{"-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"}, 0x0809},
}

func TestExtraSchemesInterop(t *testing.T) {
	for _, c := range extraSchemeCases {
		t.Run(c.name, func(t *testing.T) {
			cert, key := opensslCert(t, c.key...)
			addr := opensslServer(t, cert, key, "-tls1_3")
			if _, err := dialOpenSSL(t, addr, withSchemes(handshakeSpec(nil, VersionTLS13), c.scheme)); err != nil {
				t.Fatalf("offered %v: %v", c.scheme, err)
			}
			if _, err := dialOpenSSL(t, addr, withSchemes(handshakeSpec(nil, VersionTLS13), stdtls.ECDSAWithP256AndSHA256)); err == nil {
				t.Fatalf("completed without offering %v", c.scheme)
			}
		})
	}
}

func TestExtraSchemesTLS12Interop(t *testing.T) {
	for _, c := range []struct {
		name   string
		key    []string
		scheme stdtls.SignatureScheme
		curve  stdtls.CurveID
	}{
		{"brainpoolP256r1", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:brainpoolP256r1"}, 0x0403, 26},
		{"rsa-pss", []string{"-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"}, 0x0809, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			cert, key := opensslCert(t, c.key...)
			addr := opensslServer(t, cert, key, "-tls1_2")
			spec := withSchemes(handshakeSpec(nil, VersionTLS12), c.scheme)
			if c.curve != 0 {
				spec = withCurves(spec, stdtls.X25519, stdtls.CurveP256, c.curve)
			}
			if _, err := dialOpenSSL(t, addr, spec); err != nil {
				t.Fatal(err)
			}
		})
	}
}
