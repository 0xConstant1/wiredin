package tls

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"

	"github.com/klauspost/compress/zstd"
	brrr "github.com/molecule-man/go-brrr"
	"golang.org/x/crypto/cryptobyte"
)

func compressFor(t *testing.T, alg CertCompressionAlgo, in []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	var err error
	switch alg {
	case CertCompressionZlib:
		w = zlib.NewWriter(&b)
	case CertCompressionBrotli:
		w, err = brrr.NewWriterOptions(&b, 5, brrr.WriterOptions{})
	case CertCompressionZstd:
		w, err = zstd.NewWriter(&b)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(in); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func compressedCertMsg(alg uint16, n int, comp []byte, trailing []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(uTypeCompressedCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(alg)
		b.AddUint24(uint32(n))
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(comp) })
		b.AddBytes(trailing)
	})
	return b.BytesOrPanic()
}

func certCompConn(t *testing.T, vers uint16, algs ...CertCompressionAlgo) *Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	go io.Copy(io.Discard, server)
	spec := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}}
	if algs != nil {
		spec.Extensions = []Extension{&CompressCertificateExtension{Algorithms: algs}}
	}
	c := UClient(client, &Config{}, spec)
	c.vers = vers
	return c
}

func testCertBody(t *testing.T) []byte {
	t.Helper()
	m := &certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{bytes.Repeat([]byte("cert"), 300)}}}
	raw, err := m.marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw[4:]
}

func TestCompressedCertificate(t *testing.T) {
	body := testCertBody(t)
	for _, alg := range []CertCompressionAlgo{CertCompressionZlib, CertCompressionBrotli, CertCompressionZstd} {
		c := certCompConn(t, VersionTLS13, alg)
		msg := compressedCertMsg(uint16(alg), len(body), compressFor(t, alg, body), nil)
		h := sha256.New()
		m, err := c.unmarshalHandshakeMessage(msg, h)
		if err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		cm, ok := m.(*certificateMsgTLS13)
		if !ok || len(cm.certificate.Certificate) != 1 || !bytes.Equal(cm.certificate.Certificate[0], bytes.Repeat([]byte("cert"), 300)) {
			t.Fatalf("alg %d: got %T %+v", alg, m, m)
		}
		want := sha256.Sum256(msg)
		if !bytes.Equal(h.Sum(nil), want[:]) {
			t.Fatalf("alg %d: transcript did not get the compressed message", alg)
		}
	}
}

func TestCompressedCertificateErrors(t *testing.T) {
	body := testCertBody(t)
	zl := compressFor(t, CertCompressionZlib, body)
	notCert := []byte{0xff, 0xff, 0xff}
	for _, c := range []struct {
		name  string
		vers  uint16
		algs  []CertCompressionAlgo
		msg   []byte
		alert alert
	}{
		{"unoffered", VersionTLS13, []CertCompressionAlgo{CertCompressionBrotli}, compressedCertMsg(1, len(body), zl, nil), alertBadCertificate},
		{"too large", VersionTLS13, []CertCompressionAlgo{CertCompressionZlib}, compressedCertMsg(1, maxHandshakeCertificateMsg+1, zl, nil), alertBadCertificate},
		{"shorter", VersionTLS13, []CertCompressionAlgo{CertCompressionZlib}, compressedCertMsg(1, len(body)+1, zl, nil), alertBadCertificate},
		{"longer", VersionTLS13, []CertCompressionAlgo{CertCompressionZlib}, compressedCertMsg(1, len(body)-1, zl, nil), alertBadCertificate},
		{"trailing", VersionTLS13, []CertCompressionAlgo{CertCompressionZlib}, compressedCertMsg(1, len(body), zl, []byte{0}), alertDecodeError},
		{"not a certificate", VersionTLS13, []CertCompressionAlgo{CertCompressionZlib},
			compressedCertMsg(1, len(notCert), compressFor(t, CertCompressionZlib, notCert), nil), alertDecodeError},
		{"not offered at all", VersionTLS13, nil, compressedCertMsg(1, len(body), zl, nil), alertUnexpectedMessage},
		{"TLS 1.2", VersionTLS12, []CertCompressionAlgo{CertCompressionZlib}, compressedCertMsg(1, len(body), zl, nil), alertUnexpectedMessage},
	} {
		conn := certCompConn(t, c.vers, c.algs...)
		_, err := conn.unmarshalHandshakeMessage(c.msg, nil)
		var a alert
		if !errors.As(err, &a) || a != c.alert {
			t.Errorf("%s: %v, want alert %d", c.name, err, c.alert)
		}
	}
}

func TestValidateCertCompression(t *testing.T) {
	for _, algs := range [][]CertCompressionAlgo{nil, {CertCompressionZlib, 4}} {
		s := &ClientHelloSpec{CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
			Extensions: []Extension{&CompressCertificateExtension{Algorithms: algs}}}
		if s.Validate() == nil {
			t.Errorf("%v validated", algs)
		}
	}
	var b cryptobyte.Builder
	(&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionBrotli, CertCompressionZlib}}).render(&b, &clientHelloMsg{})
	if got := b.BytesOrPanic(); !bytes.Equal(got, []byte{0, 27, 0, 5, 4, 0, 2, 0, 1}) {
		t.Fatalf("render %x", got)
	}
}

// A zstd frame header declaring a 512 MiB window must not make the client
// reserve it.
func TestCompressedCertificateHostileWindow(t *testing.T) {
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 19 << 3, 0x09, 0x00, 0x00, 'x'}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := uDecompress(CertCompressionZstd, frame, 1000)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("hostile frame decompressed")
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Fatalf("allocated %d MiB", got>>20)
	}
}
