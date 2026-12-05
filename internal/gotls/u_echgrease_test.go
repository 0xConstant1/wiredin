package tls

import (
	stdtls "crypto/tls"
	"slices"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

func echGreaseSpec(curves, shares []stdtls.CurveID) *ClientHelloSpec {
	s := sharesSpec(curves, shares)
	s.CipherSuites = append([]uint16{GREASE}, s.CipherSuites...)
	s.Extensions = append([]Extension{&GREASEExtension{}, &GREASEECHExtension{
		CipherSuites:   []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}},
		PayloadLengths: []uint16{128, 160, 192, 224},
	}}, s.Extensions...)
	return s
}

type echGreaseBody struct {
	kdf, aead uint16
	configID  uint8
	enc       []byte
	payload   int
}

func parseECHGrease(t *testing.T, body []byte) echGreaseBody {
	t.Helper()
	s := cryptobyte.String(body)
	var typ uint8
	var out echGreaseBody
	var enc, payload cryptobyte.String
	if !s.ReadUint8(&typ) || typ != 0 || !s.ReadUint16(&out.kdf) || !s.ReadUint16(&out.aead) ||
		!s.ReadUint8(&out.configID) || !s.ReadUint16LengthPrefixed(&enc) || !s.ReadUint16LengthPrefixed(&payload) || !s.Empty() {
		t.Fatalf("malformed ECH GREASE %x", body)
	}
	out.enc, out.payload = enc, len(payload)
	return out
}

func TestECHGREASEBody(t *testing.T) {
	spec := echGreaseSpec([]stdtls.CurveID{stdtls.X25519}, []stdtls.CurveID{stdtls.X25519})
	var encs [][]byte
	for range 2 {
		exts := parseExts(t, captureHello(t, specClient(&Config{ServerName: "example.com"}, spec)))
		e := parseECHGrease(t, extBody(t, exts, extensionEncryptedClientHello))
		if e.kdf != 1 || e.aead != 1 || len(e.enc) != 32 || !slices.Contains([]int{144, 176, 208, 240}, e.payload) {
			t.Fatalf("ECH GREASE %+v", e)
		}
		encs = append(encs, e.enc)
	}
	if string(encs[0]) == string(encs[1]) {
		t.Fatal("enc repeated across connections")
	}
}

func TestECHGREASEAfterHRR(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.CurvePreferences = []stdtls.CurveID{stdtls.CurveP256} })
	g := stdtls.CurveID(GREASE)
	spec := echGreaseSpec([]stdtls.CurveID{g, stdtls.X25519, stdtls.CurveP256}, []stdtls.CurveID{g, stdtls.X25519})
	c, rc := dialRecorded(t, p, spec)
	echo(t, c)
	hellos := rc.hellos()
	if len(hellos) != 2 {
		t.Fatalf("%d hellos, want 2 (HRR)", len(hellos))
	}
	e1 := extBody(t, parseExts(t, hellos[0]), extensionEncryptedClientHello)
	e2 := extBody(t, parseExts(t, hellos[1]), extensionEncryptedClientHello)
	if string(e1) != string(e2) {
		t.Fatal("ECH GREASE changed after HRR")
	}
	if helloSuites(t, hellos[0])[0] != helloSuites(t, hellos[1])[0] ||
		parseExts(t, hellos[0])[0].id != parseExts(t, hellos[1])[0].id {
		t.Fatal("GREASE values changed after HRR")
	}
}

func TestECHGREASEValidate(t *testing.T) {
	for _, e := range []*GREASEECHExtension{
		{PayloadLengths: []uint16{128}},
		{CipherSuites: []HPKESymmetricCipherSuite{{1, 1}}},
		{CipherSuites: []HPKESymmetricCipherSuite{{1, 4}}, PayloadLengths: []uint16{128}},
	} {
		s := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, Extensions: []Extension{e}}
		if s.Validate() == nil {
			t.Errorf("%+v validated", e)
		}
	}
}

func TestSCT(t *testing.T) {
	scts := [][]byte{{1, 2, 3}}
	p := testpeer.Start(t, func(c *stdtls.Config) {
		cert := c.Certificates[0]
		cert.SignedCertificateTimestamps = scts
		c.Certificates = []stdtls.Certificate{cert}
	})
	spec := handshakeSpec(t, VersionTLS13)
	spec.Extensions = append([]Extension{&SCTExtension{}}, spec.Extensions...)
	if b := extBody(t, parseExts(t, captureHello(t, specClient(&Config{ServerName: "example.com"}, spec))), extensionSCT); len(b) != 0 {
		t.Fatalf("SCT body %x", b)
	}
	c := dialPeer(t, p, peerConfig(p, spec), spec)
	got := c.ConnectionState().SignedCertificateTimestamps
	echo(t, c)
	if len(got) != 1 || string(got[0]) != "\x01\x02\x03" {
		t.Fatalf("SCTs %x", got)
	}
}
