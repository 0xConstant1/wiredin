package tls

// record_size_limit (RFC 8449).

import (
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

const uExtensionRecordSizeLimit uint16 = 28

// RecordSizeLimitExtension offers record_size_limit. Limit is the largest
// protected record plaintext the client takes, counting TLS 1.3's content
// type; it is at least 64.
type RecordSizeLimitExtension struct{ Limit uint16 }

func (*RecordSizeLimitExtension) ExtensionID() uint16 { return uExtensionRecordSizeLimit }

func (e *RecordSizeLimitExtension) apply(h *clientHelloMsg) error { return nil }
func (e *RecordSizeLimitExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, uExtensionRecordSizeLimit, func(b *cryptobyte.Builder) { b.AddUint16(e.Limit) })
}

func (c *Conn) uRecordSizeLimit() *RecordSizeLimitExtension {
	for _, e := range c.u.spec.Extensions {
		if x, ok := e.(*RecordSizeLimitExtension); ok {
			return x
		}
	}
	return nil
}

// uNegotiateRecordSizeLimit takes the server's record_size_limit from a
// ServerHello or EncryptedExtensions body, nil if it sent none. c.in is locked.
func (c *Conn) uNegotiateRecordSizeLimit(body []byte) {
	c.u.recordLimit, c.u.peerRecordLimit = 0, 0
	if body == nil {
		return
	}
	ours := c.uRecordSizeLimit()
	if ours == nil {
		c.uFail(alertUnsupportedExtension, "tls: server sent record_size_limit we did not offer")
		return
	}
	s := cryptobyte.String(body)
	var limit uint16
	if !s.ReadUint16(&limit) || !s.Empty() {
		c.uFail(alertDecodeError, "tls: malformed record_size_limit")
		return
	}
	if limit < 64 {
		c.uFail(alertIllegalParameter, "tls: server record_size_limit below 64")
		return
	}
	c.u.recordLimit, c.u.peerRecordLimit = ours.Limit, limit
}

// uServerHelloExtensions handles a TLS 1.2 ServerHello's record_size_limit,
// and drops the key shares it leaves unused; TLS 1.3 carries the limit in
// EncryptedExtensions.
func (c *Conn) uServerHelloExtensions(data []byte) {
	if c.u == nil {
		return
	}
	c.u.renegHello = false
	c.u.serverHello = slices.Clone(data)
	exts, ok := uServerHelloExts(data)
	if !ok {
		return
	}
	if _, tls13 := exts[extensionSupportedVersions]; tls13 {
		return
	}
	c.uDropKeyShares() // a TLS 1.2 server uses none of them
	c.uNegotiateRecordSizeLimit(exts[uExtensionRecordSizeLimit])
}

// uServerHelloExts returns a raw ServerHello's extensions by ID.
func uServerHelloExts(data []byte) (map[uint16][]byte, bool) {
	s := cryptobyte.String(data)
	var sid cryptobyte.String
	if !s.Skip(4+2+32) || !s.ReadUint8LengthPrefixed(&sid) || !s.Skip(3) {
		return nil, false
	}
	return uExtMap(s)
}

func uExtMap(s cryptobyte.String) (map[uint16][]byte, bool) {
	out := map[uint16][]byte{}
	if s.Empty() {
		return out, true
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		return nil, false
	}
	for !exts.Empty() {
		var id uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&body) {
			return nil, false
		}
		if body == nil {
			body = []byte{}
		}
		out[id] = body
	}
	return out, true
}

// uMaxPayload caps n, the payload of the next record of typ with data still
// to write, for ClientHello fragmentation and, once records are protected,
// at the server's record_size_limit or, with TLS 1.3 padding, at 2^14 bytes
// of plaintext, as the JDK's calculateFragmentSize does.
func (c *Conn) uMaxPayload(typ recordType, data []byte, n int) int {
	if c.u == nil {
		return n
	}
	n = c.uFragmentHello(typ, data, n)
	if c.out.cipher == nil {
		return n
	}
	limit := maxPlaintext
	if c.u.peerRecordLimit != 0 {
		limit = int(c.u.peerRecordLimit)
	} else if c.out.uPad == 0 {
		return n
	}
	if c.vers == VersionTLS13 {
		limit -= 1 + c.out.uPad
	}
	return max(min(n, limit), 1)
}

// uRecordOverflow reports whether a protected record with n bytes of
// plaintext is over our record_size_limit.
func (c *Conn) uRecordOverflow(n int) bool {
	if c.u == nil || c.u.recordLimit == 0 || c.in.cipher == nil {
		return false
	}
	if c.vers == VersionTLS13 {
		n++
	}
	return n > int(c.u.recordLimit)
}
