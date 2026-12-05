package tls

import (
	"errors"
	"hash"

	"golang.org/x/crypto/cryptobyte"
)

// [uTLS] TLS 1.3 post-handshake client authentication (RFC 8446, Section
// 4.6.2): like OpenSSL without a client certificate, answer with an empty
// Certificate and a Finished.

const extensionPostHandshakeAuth uint16 = 49

type phaState struct {
	suite      *cipherSuiteTLS13
	transcript hash.Hash // up to the client Finished
}

func helloOffersPostHandshakeAuth(exts []TLSExtension) bool {
	for _, e := range exts {
		if extensionID(e) == extensionPostHandshakeAuth {
			return true
		}
	}
	return false
}

func (hs *clientHandshakeStateTLS13) rememberPHA() {
	if hs.uconn == nil || !helloOffersPostHandshakeAuth(hs.uconn.Extensions) {
		return
	}
	hs.c.wiredin.pha = &phaState{suite: hs.suite, transcript: cloneHash(hs.transcript, hs.suite.hash)}
}

// handlePostHandshakeCertificateRequest answers a CertificateRequest at the
// front of c.hand; ok is false when there is none.
func (c *Conn) handlePostHandshakeCertificateRequest() (ok bool, err error) {
	if c.vers != VersionTLS13 {
		return false, nil
	}
	if err := c.readHandshakeBytes(4); err != nil {
		return true, err
	}
	data := c.hand.Bytes()
	if data[0] != typeCertificateRequest {
		return false, nil
	}
	if c.wiredin.pha == nil {
		return false, nil
	}
	n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if n > maxHandshake {
		c.sendAlert(alertInternalError)
		return true, c.in.setErrorLocked(errors.New("tls: CertificateRequest too large"))
	}
	if err := c.readHandshakeBytes(4 + n); err != nil {
		return true, err
	}
	req := c.hand.Next(4 + n)

	s := cryptobyte.String(req[4:])
	var context, exts cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&context) || len(context) == 0 ||
		!s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		c.sendAlert(alertDecodeError)
		return true, c.in.setErrorLocked(errors.New("tls: malformed post-handshake CertificateRequest"))
	}
	// signature_algorithms is mandatory (RFC 8446, Section 4.3.2).
	seen := map[uint16]bool{}
	for !exts.Empty() {
		var typ uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&body) || seen[typ] {
			c.sendAlert(alertDecodeError)
			return true, c.in.setErrorLocked(errors.New("tls: malformed post-handshake CertificateRequest extensions"))
		}
		seen[typ] = true
	}
	if !seen[extensionSignatureAlgorithms] {
		c.sendAlert(alertMissingExtension)
		return true, c.in.setErrorLocked(errors.New("tls: post-handshake CertificateRequest without signature_algorithms"))
	}

	var b cryptobyte.Builder
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(context) })
		b.AddUint24(0)
	})
	certMsg := b.BytesOrPanic()

	transcript := cloneHash(c.wiredin.pha.transcript, c.wiredin.pha.suite.hash)
	transcript.Write(req)
	transcript.Write(certMsg)

	c.out.Lock()
	defer c.out.Unlock()
	finished := &finishedMsg{verifyData: c.wiredin.pha.suite.finishedHash(c.out.trafficSecret, transcript)}
	finishedMsg, err := finished.marshal()
	if err != nil {
		return true, err
	}
	if _, err := c.writeRecordLocked(recordTypeHandshake, append(certMsg, finishedMsg...)); err != nil {
		return true, err
	}
	return true, nil
}
