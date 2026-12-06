package tls

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

func TestRecordSizeLimitRender(t *testing.T) {
	var b cryptobyte.Builder
	renderExt(&b, &RecordSizeLimitExtension{Limit: 0x4001}, &clientHelloMsg{})
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x00, 0x1c, 0x00, 0x02, 0x40, 0x01}; !bytes.Equal(out, want) {
		t.Errorf("rendered %x, want %x", out, want)
	}
	var g int
	e, err := uParseExtension(28, cryptobyte.String{0x40, 0x01}, &g)
	if err != nil {
		t.Fatal(err)
	}
	if x, ok := e.(*RecordSizeLimitExtension); !ok || x.Limit != 0x4001 {
		t.Errorf("parsed %#v", e)
	}
	if _, err := uParseExtension(28, cryptobyte.String{0x40}, &g); err == nil {
		t.Error("parsed a 1-byte record_size_limit")
	}
	s := handshakeSpec(t, VersionTLS13)
	s.Extensions = append(s.Extensions, &RecordSizeLimitExtension{Limit: 63})
	if err := s.Validate(); err == nil {
		t.Error("Validate accepted a limit of 63")
	}
}

func recordLimitSpec(t *testing.T, version uint16, limit uint16) *ClientHelloSpec {
	s := handshakeSpec(t, version)
	if limit != 0 {
		s.Extensions = append(s.Extensions, &RecordSizeLimitExtension{Limit: limit})
	}
	return s
}

func rslEncryptedExtensions(limit []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			addExt(b, 28, func(b *cryptobyte.Builder) { b.AddBytes(limit) })
		})
	})
	return b.BytesOrPanic()
}

func rslServerHello(limit []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typeServerHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(VersionTLS12)
		b.AddBytes(make([]byte, 32))
		b.AddUint8(0)
		b.AddUint16(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			addExt(b, 28, func(b *cryptobyte.Builder) { b.AddBytes(limit) })
		})
	})
	return b.BytesOrPanic()
}

func TestRecordSizeLimitErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		offer   uint16
		msg     []byte
		want    alert
	}{
		{"TLS 1.3 below 64", VersionTLS13, 0x4001, rslEncryptedExtensions([]byte{0, 63}), alertIllegalParameter},
		{"TLS 1.3 unoffered", VersionTLS13, 0, rslEncryptedExtensions([]byte{0x40, 0}), alertUnsupportedExtension},
		{"TLS 1.3 malformed", VersionTLS13, 0x4001, rslEncryptedExtensions([]byte{0x40}), alertDecodeError},
		{"TLS 1.2 below 64", VersionTLS12, 0x4000, rslServerHello([]byte{0, 63}), alertIllegalParameter},
		{"TLS 1.2 unoffered", VersionTLS12, 0, rslServerHello([]byte{0x40, 0}), alertUnsupportedExtension},
	} {
		client, server := net.Pipe()
		go io.Copy(io.Discard, server)
		rc := &uRecordingConn{Conn: client}
		c := UClient(rc, &Config{ServerName: "example.com"}, recordLimitSpec(t, tc.version, tc.offer))
		if tc.msg[0] == typeServerHello {
			c.uServerHelloExtensions(tc.msg)
		} else {
			c.uServerEncryptedExtensions(tc.msg)
		}
		if out := rc.written(); len(out) != 7 || alert(out[6]) != tc.want {
			t.Errorf("%s: wrote %x, want alert %d", tc.name, out, tc.want)
		}
		if c.in.err == nil {
			t.Errorf("%s: the connection is still usable", tc.name)
		}
		client.Close()
		server.Close()
	}
}

func TestRecordSizeLimitOverflow(t *testing.T) {
	cconn, sconn := net.Pipe()
	cfg := testConfigServer.Clone()
	cfg.DynamicRecordSizingDisabled = true
	s := Server(sconn, cfg)
	defer s.Close()
	defer cconn.Close()
	c := UClient(cconn, &Config{ServerName: "example.com", InsecureSkipVerify: true}, handshakeSpec(t, VersionTLS13))
	errc := make(chan error, 1)
	go func() { errc <- s.Handshake() }()
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	c.u.recordLimit = 512
	go s.Write(make([]byte, 1000))
	go s.Read(make([]byte, 1))
	if _, err := c.Read(make([]byte, 1000)); err == nil || !strings.Contains(err.Error(), "record overflow") {
		t.Errorf("read a 1000-byte record under a 512 limit: %v", err)
	}
}

// TestRecordSizeLimitPackedFlight: a bad record_size_limit fails the
// handshake even when the rest of the server's flight shares its record.
func TestRecordSizeLimitPackedFlight(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer s.Close()
		if _, err := readRecord(s); err != nil {
			got <- nil
			return
		}
		var b cryptobyte.Builder
		b.AddUint8(typeServerHello)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(VersionTLS12)
			b.AddBytes(make([]byte, 32))
			b.AddUint8(0)
			b.AddUint16(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
			b.AddUint8(0)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(extensionRenegotiationInfo)
				b.AddUint16(1)
				b.AddUint8(0)
				b.AddUint16(uExtensionRecordSizeLimit)
				b.AddUint16(2)
				b.AddUint16(63)
			})
		})
		b.AddBytes([]byte{typeServerHelloDone, 0, 0, 0})
		msg := b.BytesOrPanic()
		s.Write(append([]byte{22, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...))
		rest, _ := io.ReadAll(s)
		got <- rest
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	spec := handshakeSpec(t, VersionTLS12)
	spec.Extensions = append(spec.Extensions, &RecordSizeLimitExtension{Limit: 0x4001})
	c := UClient(nc, &Config{ServerName: "example.com", InsecureSkipVerify: true}, spec)
	err = c.Handshake()
	nc.Close()
	if err == nil || !strings.Contains(err.Error(), "below 64") {
		t.Errorf("handshake error %v, want the record_size_limit one", err)
	}
	if b := <-got; !bytes.Equal(b, []byte{21, 3, 1, 0, 2, 2, 47}) {
		t.Errorf("client sent %x after the flight, want one illegal_parameter alert", b)
	}
}
