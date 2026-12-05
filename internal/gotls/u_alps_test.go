package tls

import (
	"bytes"
	"crypto/sha256"
	stdtls "crypto/tls"
	"io"
	"net"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

func alpsSpec(e *ApplicationSettingsExtension) *ClientHelloSpec {
	s := handshakeSpec(nil, VersionTLS13)
	s.Extensions = append([]Extension{e}, s.Extensions...)
	return s
}

func TestALPSRender(t *testing.T) {
	for _, c := range []struct {
		cp, want uint16
	}{{0, 17613}, {17513, 17513}} {
		spec := alpsSpec(&ApplicationSettingsExtension{CodePoint: c.cp, Protocols: []string{"h2", "http/1.1"}})
		body := extBody(t, parseExts(t, captureHello(t, specClient(&Config{ServerName: "example.com"}, spec))), c.want)
		if want := []byte("\x00\x0c\x02h2\x08http/1.1"); !bytes.Equal(body, want) {
			t.Fatalf("code point %d: body %q", c.want, body)
		}
	}
}

// alpsConn is a client that offered ALPS and saw serverEE; it returns what
// the client writes.
func alpsConn(t *testing.T, protocol string, serverEE []byte) (*clientHandshakeStateTLS13, <-chan []byte) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	writes := make(chan []byte, 4)
	go func() {
		for {
			hdr := make([]byte, 5)
			if _, err := io.ReadFull(server, hdr); err != nil {
				close(writes)
				return
			}
			rec := make([]byte, int(hdr[3])<<8|int(hdr[4]))
			io.ReadFull(server, rec)
			writes <- append(hdr, rec...)
		}
	}()
	spec := alpsSpec(&ApplicationSettingsExtension{Protocols: []string{"h2"},
		Settings: map[string][]byte{"h2": {0, 1, 0, 0, 0x10, 0}}})
	c := UClient(client, &Config{}, spec)
	c.vers, c.clientProtocol = VersionTLS13, protocol
	c.uServerEncryptedExtensions(serverEE)
	return &clientHandshakeStateTLS13{c: c, transcript: sha256.New()}, writes
}

func serverEE(alps []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			addExt(b, extensionALPN, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("h2")) })
				})
			})
			if alps != nil {
				addExt(b, 17613, func(b *cryptobyte.Builder) { b.AddBytes(alps) })
			}
		})
	})
	return b.BytesOrPanic()
}

func TestALPSClientEncryptedExtensions(t *testing.T) {
	hs, writes := alpsConn(t, "h2", serverEE([]byte{0, 3, 0, 0, 0, 100}))
	if err := hs.uSendClientEncryptedExtensions(); err != nil {
		t.Fatal(err)
	}
	rec := <-writes
	msg := []byte{typeEncryptedExtensions, 0, 0, 12, 0, 10, 0x44, 0xcd, 0, 6, 0, 1, 0, 0, 0x10, 0}
	if recordType(rec[0]) != recordTypeHandshake || !bytes.Equal(rec[5:], msg) {
		t.Fatalf("client wrote %x", rec)
	}
	want := sha256.Sum256(msg)
	if !bytes.Equal(hs.transcript.Sum(nil), want[:]) {
		t.Fatal("client EncryptedExtensions not in the transcript")
	}
}

func TestALPSServerSilent(t *testing.T) {
	hs, _ := alpsConn(t, "h2", serverEE(nil))
	if err := hs.uSendClientEncryptedExtensions(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hs.transcript.Sum(nil), sha256.New().Sum(nil)) {
		t.Fatal("wrote a client EncryptedExtensions without server ALPS")
	}
}

func TestALPSNotNegotiated(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.NextProtos = []string{"h2"} })
	spec := alpsSpec(&ApplicationSettingsExtension{Protocols: []string{"h2"}})
	c := dialPeer(t, p, peerConfig(p, spec), spec)
	echo(t, c)
}

func TestALPSUnoffered(t *testing.T) {
	for _, protocol := range []string{"", "http/1.1"} {
		hs, writes := alpsConn(t, protocol, serverEE([]byte{}))
		if err := hs.uSendClientEncryptedExtensions(); err == nil {
			t.Fatalf("protocol %q: no error", protocol)
		}
		if rec := <-writes; recordType(rec[0]) != recordTypeAlert || rec[6] != byte(alertUnsupportedExtension) {
			t.Fatalf("protocol %q: client wrote %x", protocol, rec)
		}
	}
}
