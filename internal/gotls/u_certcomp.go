package tls

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/klauspost/compress/zstd"
	brrr "github.com/molecule-man/go-brrr"
	"golang.org/x/crypto/cryptobyte"
)

const uTypeCompressedCertificate uint8 = 25

// CertCompressionAlgo is an RFC 8879 certificate compression algorithm.
type CertCompressionAlgo uint16

const (
	CertCompressionZlib   CertCompressionAlgo = 1
	CertCompressionBrotli CertCompressionAlgo = 2
	CertCompressionZstd   CertCompressionAlgo = 3
)

// CompressCertificateExtension offers certificate compression (RFC 8879); the
// server's CompressedCertificate is decompressed with the algorithm it chose.
type CompressCertificateExtension struct{ Algorithms []CertCompressionAlgo }

func (*CompressCertificateExtension) ExtensionID() uint16 { return uExtensionCompressCertificate }

func (e *CompressCertificateExtension) apply(h *clientHelloMsg) error { return nil }
func (e *CompressCertificateExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, uExtensionCompressCertificate, func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, a := range e.Algorithms {
				b.AddUint16(uint16(a))
			}
		})
	})
}

func (e *CompressCertificateExtension) validate() error {
	if len(e.Algorithms) == 0 {
		return errors.New("tls: CompressCertificateExtension offers no algorithm")
	}
	for _, a := range e.Algorithms {
		if a < CertCompressionZlib || a > CertCompressionZstd {
			return fmt.Errorf("tls: spec offers certificate compression algorithm %d, which is not supported", a)
		}
	}
	return nil
}

func (c *Conn) uCertCompressionAlgos() []CertCompressionAlgo {
	if c.u == nil {
		return nil
	}
	for _, e := range c.u.spec.Extensions {
		if x, ok := e.(*CompressCertificateExtension); ok {
			return x.Algorithms
		}
	}
	return nil
}

// uCompressedCertificate reads a CompressedCertificate as the Certificate it carries.
func (c *Conn) uCompressedCertificate(data []byte, transcript transcriptHash) (handshakeMessage, error) {
	algs := c.uCertCompressionAlgos()
	if c.vers != VersionTLS13 || len(algs) == 0 {
		return nil, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
	}
	s := cryptobyte.String(data[4:])
	var alg uint16
	var n uint32
	var comp cryptobyte.String
	if !s.ReadUint16(&alg) || !s.ReadUint24(&n) || !s.ReadUint24LengthPrefixed(&comp) || len(comp) == 0 || !s.Empty() {
		return nil, c.in.setErrorLocked(c.sendAlert(alertDecodeError))
	}
	if !slices.Contains(algs, CertCompressionAlgo(alg)) || n > maxHandshakeCertificateMsg {
		return nil, c.in.setErrorLocked(c.sendAlert(alertBadCertificate))
	}
	body, err := uDecompress(CertCompressionAlgo(alg), comp, int(n))
	if err != nil {
		return nil, c.in.setErrorLocked(c.sendAlert(alertBadCertificate))
	}
	msg := append([]byte{typeCertificate, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
	c.uServerCertificate(msg)
	if c.in.err != nil {
		return nil, c.in.err
	}
	m := new(certificateMsgTLS13)
	if !m.unmarshal(msg) {
		return nil, c.in.setErrorLocked(c.sendAlert(alertDecodeError))
	}
	if transcript != nil {
		transcript.Write(data)
	}
	return m, nil
}

func uDecompress(alg CertCompressionAlgo, in []byte, n int) ([]byte, error) {
	var r io.Reader
	switch alg {
	case CertCompressionZlib:
		zr, err := zlib.NewReader(bytes.NewReader(in))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	case CertCompressionBrotli:
		br := brrr.NewReader(bytes.NewReader(in))
		defer br.Close()
		r = br
	case CertCompressionZstd:
		zr, err := zstd.NewReader(bytes.NewReader(in), zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(maxHandshakeCertificateMsg), zstd.WithDecoderMaxMemory(maxHandshakeCertificateMsg))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	default:
		return nil, errors.New("tls: unknown certificate compression algorithm")
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	var extra [1]byte
	if _, err := io.ReadFull(r, extra[:]); err != io.EOF {
		return nil, errors.New("tls: decompressed certificate is longer than claimed")
	}
	return out, nil
}
