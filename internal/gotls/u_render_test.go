package tls

import (
	"bytes"
	stdtls "crypto/tls"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

// captureHello returns the first handshake message a client writes.
func captureHello(t *testing.T, newConn func(net.Conn) *Conn) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	c := newConn(client)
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

type renderedExt struct {
	id   uint16
	body []byte
}

func parseExts(t *testing.T, msg []byte) []renderedExt {
	t.Helper()
	s := cryptobyte.String(msg[4:])
	var sid, suites, comp, exts cryptobyte.String
	if !s.Skip(2+32) || !s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16LengthPrefixed(&suites) ||
		!s.ReadUint8LengthPrefixed(&comp) {
		t.Fatal("malformed hello")
	}
	if s.Empty() {
		return nil
	}
	if !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		t.Fatal("malformed extensions")
	}
	var out []renderedExt
	for !exts.Empty() {
		var id uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&body) {
			t.Fatal("malformed extension")
		}
		out = append(out, renderedExt{id, body})
	}
	return out
}

func extIDs(exts []renderedExt) []uint16 {
	var ids []uint16
	for _, e := range exts {
		ids = append(ids, e.id)
	}
	return ids
}

func specClient(config *Config, spec *ClientHelloSpec) func(net.Conn) *Conn {
	return func(c net.Conn) *Conn { return UClient(c, config, spec) }
}

func TestRenderOrder(t *testing.T) {
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Extensions: []Extension{
			&GenericExtension{ID: 0xfe00, Data: []byte{1}},
			&SNIExtension{},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519}},
			&GenericExtension{ID: 0xfe01},
		},
	}
	msg := captureHello(t, specClient(&Config{ServerName: "example.com", MaxVersion: VersionTLS12}, spec))
	exts := parseExts(t, msg)
	if got, want := extIDs(exts), []uint16{0xfe00, 0, 10, 0xfe01}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ids = %x, want %x", got, want)
	}
	if !bytes.Contains(exts[1].body, []byte("example.com")) {
		t.Errorf("sni body = %x", exts[1].body)
	}
	if !bytes.Equal(exts[0].body, []byte{1}) {
		t.Errorf("generic body = %x", exts[0].body)
	}
}

func TestRenderNoSNIForIP(t *testing.T) {
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Extensions:   []Extension{&SNIExtension{}, &ExtendedMasterSecretExtension{}},
	}
	msg := captureHello(t, specClient(&Config{ServerName: "127.0.0.1", InsecureSkipVerify: true, MaxVersion: VersionTLS12}, spec))
	if got := extIDs(parseExts(t, msg)); !reflect.DeepEqual(got, []uint16{23}) {
		t.Fatalf("ids = %x", got)
	}
}

func TestRenderPadding(t *testing.T) {
	// 79 bytes of hello around one suite and the extension block, plus a 4-byte header per extension.
	for _, c := range []struct{ unpadded, want int }{{300, 512}, {510, 515}, {600, 600}} {
		spec := &ClientHelloSpec{
			CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			Extensions: []Extension{
				&PaddingExtension{},
				&GenericExtension{ID: 0xfe00, Data: make([]byte, c.unpadded-79-4)},
			},
		}
		msg := captureHello(t, specClient(&Config{ServerName: "x", MaxVersion: VersionTLS12}, spec))
		if len(msg) != c.want {
			t.Errorf("unpadded %d: rendered %d bytes, want %d", c.unpadded, len(msg), c.want)
		}
	}
}

func TestStockHelloUnchanged(t *testing.T) {
	msg := captureHello(t, func(c net.Conn) *Conn { return Client(c, &Config{ServerName: "example.com"}) })
	var m clientHelloMsg
	if !m.unmarshal(msg) {
		t.Fatal("unmarshal")
	}
	m.original = nil
	again, err := m.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, msg) {
		t.Fatal("stock hello is not Go's encoding")
	}
}

func handshakeSpec(_ *testing.T, version uint16) *ClientHelloSpec {
	versions := []uint16{VersionTLS13, VersionTLS12}
	if version == VersionTLS12 {
		versions = versions[1:]
	}
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
			TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		Extensions: []Extension{
			&RenegotiationInfoExtension{},
			&SNIExtension{},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}},
			&ALPNExtension{Protocols: []string{"h2"}},
			&ExtendedMasterSecretExtension{},
			&SignatureAlgorithmsExtension{Schemes: []stdtls.SignatureScheme{
				stdtls.ECDSAWithP256AndSHA256, stdtls.PSSWithSHA256, stdtls.PKCS1WithSHA256,
			}},
			&SupportedVersionsExtension{Versions: versions},
			&PSKKeyExchangeModesExtension{Modes: []uint8{pskModeDHE}},
			&KeyShareExtension{Groups: []stdtls.CurveID{stdtls.X25519}},
		},
	}
}

func peerConfig(p *testpeer.Peer, spec *ClientHelloSpec) *Config {
	min, max := spec.versions()
	return &Config{ServerName: p.ServerName, RootCAs: p.Roots, MinVersion: min, MaxVersion: max, NextProtos: []string{"h2"}}
}

func echo(t *testing.T, c *Conn) {
	t.Helper()
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func dialPeer(t *testing.T, p *testpeer.Peer, config *Config, spec *ClientHelloSpec) *Conn {
	t.Helper()
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	c := UClient(nc, config, spec)
	if err := c.Handshake(); err != nil {
		nc.Close()
		t.Fatal(err)
	}
	return c
}

func TestHandshakeTLS13(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	spec := handshakeSpec(t, VersionTLS13)
	c := dialPeer(t, p, peerConfig(p, spec), spec)
	st := c.ConnectionState()
	echo(t, c)
	if st.Version != VersionTLS13 || st.NegotiatedProtocol != "h2" {
		t.Fatalf("version %x alpn %q", st.Version, st.NegotiatedProtocol)
	}
}

func TestHandshakeTLS12(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	spec := handshakeSpec(t, VersionTLS12)
	c := dialPeer(t, p, peerConfig(p, spec), spec)
	st := c.ConnectionState()
	echo(t, c)
	if st.Version != VersionTLS12 || st.NegotiatedProtocol != "h2" {
		t.Fatalf("version %x alpn %q", st.Version, st.NegotiatedProtocol)
	}
}

func TestSpecSharedAcrossConns(t *testing.T) {
	p := testpeer.Start(t, nil)
	spec := handshakeSpec(t, VersionTLS13)
	before := handshakeSpec(t, VersionTLS13)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nc, err := net.Dial("tcp", p.Addr)
			if err != nil {
				t.Error(err)
				return
			}
			c := UClient(nc, peerConfig(p, spec), spec)
			if err := c.Handshake(); err != nil {
				t.Error(err)
			}
			c.Close()
		}()
	}
	wg.Wait()
	if !reflect.DeepEqual(spec, before) {
		t.Fatal("rendering wrote to the spec")
	}
}

func TestRenderSNIRequiresDot(t *testing.T) {
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Extensions:   []Extension{&SNIExtension{}, &ExtendedMasterSecretExtension{}},
	}
	for _, c := range []struct {
		host  string
		stack Stack
		want  []uint16
	}{
		{"localhost", SunJSSE25(), []uint16{23}},
		{"example.com", SunJSSE25(), []uint16{0, 23}},
		{"localhost", Stack{}, []uint16{0, 23}},
	} {
		config := &Config{ServerName: c.host, InsecureSkipVerify: true, MaxVersion: VersionTLS12}
		msg := captureHello(t, func(nc net.Conn) *Conn { return UClientWithStack(nc, config, spec, c.stack) })
		if got := extIDs(parseExts(t, msg)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s with %+v: ids = %v, want %v", c.host, c.stack, got, c.want)
		}
	}
}

func TestRenderFixedPadding(t *testing.T) {
	for _, length := range []int{1, 300, 1000} {
		spec := &ClientHelloSpec{
			CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			Extensions:   []Extension{&SNIExtension{}, &PaddingExtension{Length: length}},
		}
		msg := captureHello(t, specClient(&Config{ServerName: "x", MaxVersion: VersionTLS12}, spec))
		exts := parseExts(t, msg)
		if got := exts[len(exts)-1]; got.id != uExtensionPadding || len(got.body) != length {
			t.Errorf("Length %d: last extension %d of %d bytes", length, got.id, len(got.body))
		}
	}
	for _, length := range []int{-1, 0x10000} {
		spec := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, Extensions: []Extension{&PaddingExtension{Length: length}}}
		if spec.Validate() == nil {
			t.Errorf("Length %d validated", length)
		}
	}
}

func TestRenderNoSessionID(t *testing.T) {
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		Extensions:   []Extension{&SNIExtension{}},
		NoSessionID:  true,
	}
	msg := captureHello(t, specClient(&Config{ServerName: "x", MaxVersion: VersionTLS12}, spec))
	if sidLen := msg[4+2+32]; sidLen != 0 {
		t.Fatalf("session ID of %d bytes", sidLen)
	}
}
