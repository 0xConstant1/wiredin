package wiredin

import (
	"crypto/tls"
	"io"
	"net"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func testSpec(version uint16) *ClientHelloSpec {
	versions := []uint16{tls.VersionTLS13, tls.VersionTLS12}
	if version == tls.VersionTLS12 {
		versions = versions[1:]
	}
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		Extensions: []Extension{
			&RenegotiationInfoExtension{},
			&SNIExtension{},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256}},
			&SessionTicketExtension{},
			&ALPNExtension{Protocols: []string{"h2"}},
			&ExtendedMasterSecretExtension{},
			&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
			}},
			&SupportedVersionsExtension{Versions: versions},
			&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&KeyShareExtension{Groups: []tls.CurveID{tls.X25519}},
			&PreSharedKeyExtension{},
		},
	}
}

// chromeLikeProfile offers real or GREASE ECH in Chrome's extension shape.
func chromeLikeProfile() Profile {
	return testProfile(func() *ClientHelloSpec {
		return &ClientHelloSpec{
			CipherSuites: []uint16{GREASE, tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			Extensions: []Extension{
				&GREASEExtension{},
				&SNIExtension{},
				&GREASEECHExtension{CipherSuites: []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}}, PayloadLengths: []uint16{128}},
				&ALPNExtension{Protocols: []string{"h2"}},
				&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
				&KeyShareExtension{Groups: []tls.CurveID{tls.CurveID(GREASE), tls.X25519}},
				&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
				}},
				&SupportedVersionsExtension{Versions: []uint16{GREASE, tls.VersionTLS13, tls.VersionTLS12}},
				&SupportedCurvesExtension{Curves: []tls.CurveID{tls.CurveID(GREASE), tls.X25519, tls.CurveP256}},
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
	})
}

func testProfile(spec func() *ClientHelloSpec) Profile {
	return Profile{Name: "test", Spec: spec}
}

func tls13Profile() Profile {
	return testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS13) })
}

func dialPeer(t *testing.T, p *testpeer.Peer, config *tls.Config, prof Profile, opts ...Option) (*UConn, error) {
	t.Helper()
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	if config == nil {
		config = p.ClientConfig()
	}
	c, err := UClient(nc, config, prof, opts...)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if err := c.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func echo(t *testing.T, c *UConn) {
	t.Helper()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func captureHello(t *testing.T, p Profile, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	c, err := UClient(client, &tls.Config{ServerName: serverName}, p)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c.Handshake()
		client.Close()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return body
}
