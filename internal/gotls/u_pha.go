package tls

import (
	"errors"
	"hash"

	"golang.org/x/crypto/cryptobyte"
)

// TLS 1.3 post-handshake client authentication (RFC 8446, Section 4.6.2).

const uExtensionPostHandshakeAuth uint16 = 49

type uPHA struct {
	suite      *cipherSuiteTLS13
	transcript hash.Hash // up to the client Finished
}

func (c *Conn) uRememberPHA(hs *clientHandshakeStateTLS13) {
	if c.u == nil {
		return
	}
	for _, e := range c.u.spec.Extensions {
		if _, ok := e.(*PostHandshakeAuthExtension); ok {
			c.u.pha = &uPHA{suite: hs.suite, transcript: cloneHash(hs.transcript, hs.suite.hash)}
			return
		}
	}
}

// uPostHandshakeAuth answers a CertificateRequest at the front of c.hand with
// an empty Certificate and a Finished; ok is false when there is none to answer.
func (c *Conn) uPostHandshakeAuth() (ok bool, err error) {
	if c.u == nil || c.u.pha == nil {
		return false, nil
	}
	if err := c.readHandshakeBytes(4); err != nil {
		return true, err
	}
	data := c.hand.Bytes()
	if data[0] != typeCertificateRequest {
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
	c.retryCount++
	if c.retryCount > maxUselessRecords {
		c.sendAlert(alertUnexpectedMessage)
		return true, c.in.setErrorLocked(errors.New("tls: too many non-advancing records"))
	}
	s := cryptobyte.String(req[4:])
	var context, exts cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&context) || len(context) == 0 ||
		!s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		c.sendAlert(alertDecodeError)
		return true, c.in.setErrorLocked(errors.New("tls: malformed post-handshake CertificateRequest"))
	}
	seen := map[uint16]bool{}
	for !exts.Empty() {
		var typ uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&body) || seen[typ] {
			c.sendAlert(alertDecodeError)
			return true, c.in.setErrorLocked(errors.New("tls: malformed post-handshake CertificateRequest extensions"))
		}
		seen[typ] = true
		if typ == extensionSignatureAlgorithms {
			var list cryptobyte.String
			if !body.ReadUint16LengthPrefixed(&list) || len(list) == 0 || len(list)%2 != 0 || !body.Empty() {
				c.sendAlert(alertDecodeError)
				return true, c.in.setErrorLocked(errors.New("tls: malformed signature_algorithms in a post-handshake CertificateRequest"))
			}
		}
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
	cert := b.BytesOrPanic()
	transcript := cloneHash(c.u.pha.transcript, c.u.pha.suite.hash)
	transcript.Write(req)
	transcript.Write(cert)

	c.out.Lock()
	defer c.out.Unlock()
	fin, err := (&finishedMsg{verifyData: c.u.pha.suite.finishedHash(c.out.trafficSecret, transcript)}).marshal()
	if err != nil {
		return true, err
	}
	_, err = c.writeRecordLocked(recordTypeHandshake, append(cert, fin...))
	return true, err
}
