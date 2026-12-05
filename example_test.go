package wiredin_test

import (
	"crypto/tls"
	"testing"

	wiredin "github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/testpeer"
)

// readmeProfile is the profile README.md shows.
var readmeProfile = wiredin.Profile{Name: "mine", Spec: func() *wiredin.ClientHelloSpec {
	return &wiredin.ClientHelloSpec{
		CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256},
		Extensions: []wiredin.Extension{
			&wiredin.SNIExtension{},
			&wiredin.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519}},
			&wiredin.SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}},
			&wiredin.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
			&wiredin.KeyShareExtension{Groups: []tls.CurveID{tls.X25519}},
		},
	}
}}

func ExampleDial() {
	conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, readmeProfile)
	if err != nil {
		return
	}
	defer conn.Close()
}

func TestReadmeProfileHandshakes(t *testing.T) {
	p := testpeer.Start(t, nil)
	c, err := wiredin.Dial("tcp", p.Addr, p.ClientConfig(), readmeProfile)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
