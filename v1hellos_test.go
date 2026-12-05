package wiredin

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

// The lab profiles as impersonate 78f2e24 defines them on the v1 fork.

type openSSLHello struct {
	ciphers           []uint16
	alpn              []string
	statusRequest     bool
	postHandshakeAuth bool
	padding           bool
}

var openSSLSchemes = []tls.SignatureScheme{
	MLDSA65, MLDSA87, MLDSA44,
	0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081a, 0x081b, 0x081c,
	0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806,
	0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602,
}

func (o openSSLHello) spec() *ClientHelloSpec {
	exts := []Extension{
		&RenegotiationInfoExtension{},
		&SNIExtension{},
		&SupportedPointsExtension{Formats: []uint8{0, 1, 2}},
		&SupportedCurvesExtension{Curves: []tls.CurveID{
			tls.X25519MLKEM768, tls.X25519, tls.CurveP256, X448, tls.CurveP384, tls.CurveP521, FFDHE2048, FFDHE3072,
		}},
		&SessionTicketExtension{},
	}
	if o.statusRequest {
		exts = append(exts, &StatusRequestExtension{})
	}
	if len(o.alpn) > 0 {
		exts = append(exts, &ALPNExtension{Protocols: o.alpn})
	}
	exts = append(exts, &GenericExtension{ID: 0x0016}, &ExtendedMasterSecretExtension{})
	if o.postHandshakeAuth {
		exts = append(exts, &GenericExtension{ID: 0x0031})
	}
	exts = append(exts,
		&SignatureAlgorithmsExtension{Schemes: openSSLSchemes},
		&SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
		&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
		&KeyShareExtension{Groups: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
	)
	if o.padding {
		exts = append(exts, &PaddingExtension{})
	}
	exts = append(exts, &PreSharedKeyExtension{})
	return &ClientHelloSpec{CipherSuites: o.ciphers, CompressionMethods: []uint8{0}, Extensions: exts}
}

var jsseSchemes = []tls.SignatureScheme{
	0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
	0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601, 0x0402, 0x0303, 0x0301, 0x0302,
}

func jsseSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []Extension{
			&SNIExtension{},
			&StatusRequestExtension{},
			&SupportedCurvesExtension{Curves: []tls.CurveID{
				tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, X448,
				FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144, FFDHE8192,
			}},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
			&GenericExtension{ID: 0x0011, Data: []byte{0x00, 0x07, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}},
			&ExtendedMasterSecretExtension{},
			&SessionTicketExtension{},
			&SignatureAlgorithmsExtension{Schemes: jsseSchemes},
			&SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&SignatureAlgorithmsCertExtension{Schemes: append(append([]tls.SignatureScheme{}, jsseSchemes...), 0x0203, 0x0201, 0x0202)},
			&KeyShareExtension{Groups: []tls.CurveID{tls.X25519, tls.CurveP256}},
			&RenegotiationInfoExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

var dotNetCiphers = []uint16{
	tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	0xc024, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
	0xc028, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
}

var labProfiles = map[string]Profile{
	"prowlarr":  {Name: "prowlarr", Spec: openSSLHello{ciphers: dotNetCiphers, alpn: []string{"h2", "http/1.1"}, statusRequest: true}.spec},
	"radarr":    {Name: "radarr", Spec: openSSLHello{ciphers: dotNetCiphers, alpn: []string{"h2", "http/1.1"}, statusRequest: true}.spec},
	"sonarr":    {Name: "sonarr", Spec: openSSLHello{ciphers: dotNetCiphers, alpn: []string{"h2", "http/1.1"}}.spec},
	"nzbhydra2": {Name: "nzbhydra2", Spec: jsseSpec},
	"sabnzbd": {Name: "sabnzbd", Spec: openSSLHello{
		ciphers: []uint16{
			tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			0xc024, 0xc028, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
			0x009f, 0x009e, 0x006b, 0x0067,
		},
		alpn:              []string{"http/1.1"},
		postHandshakeAuth: true,
		padding:           true,
	}.spec},
	"nzbget": {Name: "nzbget", Spec: openSSLHello{ciphers: []uint16{
		0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b,
		0xc02f, 0x009e, 0xc024, 0xc028, 0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014,
		0x0039, 0xc009, 0xc013, 0x0033, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
	}}.spec},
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

type helloExt struct {
	id   uint16
	body []byte
}

// normalizeHello zeroes random, the session ID and the key share bytes, and splits out the extensions.
func normalizeHello(t *testing.T, msg []byte) ([]byte, []helloExt) {
	t.Helper()
	msg = append([]byte(nil), msg...)
	clear(msg[6 : 6+32])
	sidLen := int(msg[38])
	clear(msg[39 : 39+sidLen])
	s := cryptobyte.String(msg[39+sidLen:])
	var suites, comp, exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&suites) || !s.ReadUint8LengthPrefixed(&comp) ||
		!s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		t.Fatal("malformed hello")
	}
	var out []helloExt
	for !exts.Empty() {
		var id uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&body) {
			t.Fatal("malformed extension")
		}
		if id == 51 {
			for b := body[2:]; len(b) > 0; {
				n := int(b[2])<<8 | int(b[3])
				clear(b[4 : 4+n])
				b = b[4+n:]
			}
		}
		out = append(out, helloExt{id, body})
	}
	return msg, out
}

func TestV1Hellos(t *testing.T) {
	for name, p := range labProfiles {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "v1hellos", name+".hex"))
			if err != nil {
				t.Fatal(err)
			}
			v1, err := hex.DecodeString(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			want, wantExts := normalizeHello(t, v1)
			got, gotExts := normalizeHello(t, captureHello(t, p, "example.com"))
			if string(got) == string(want) {
				return
			}
			for i := range min(len(gotExts), len(wantExts)) {
				if gotExts[i].id != wantExts[i].id || string(gotExts[i].body) != string(wantExts[i].body) {
					t.Fatalf("extension %d differs: got %#04x %x, v1 %#04x %x", i,
						gotExts[i].id, gotExts[i].body, wantExts[i].id, wantExts[i].body)
				}
			}
			t.Fatalf("hello differs (%d bytes, v1 %d; %d extensions, v1 %d): %s", len(got), len(want),
				len(gotExts), len(wantExts), fmt.Sprintf("%x", got[:min(len(got), 80)]))
		})
	}
}

func TestLabProfilesHandshake(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} })
	for name, prof := range labProfiles {
		t.Run(name, func(t *testing.T) {
			c, err := dialPeer(t, p, nil, prof)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			echo(t, c)
			if v := c.ConnectionState().Version; v != tls.VersionTLS13 {
				t.Fatalf("version %x", v)
			}
		})
	}
}
