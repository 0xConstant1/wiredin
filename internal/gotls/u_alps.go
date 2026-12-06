package tls

import (
	"bytes"
	"errors"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

const (
	uExtensionALPS    uint16 = 17613
	uExtensionALPSOld uint16 = 17513
)

// ApplicationSettingsExtension offers ALPS for Protocols. When the server
// answers with its settings, the client sends Settings[protocol] (none if
// absent) in an EncryptedExtensions message before its Certificate/Finished.
type ApplicationSettingsExtension struct {
	CodePoint uint16 // 0 is 17613; 17513 is the old code point
	Protocols []string
	Settings  map[string][]byte
}

func (e *ApplicationSettingsExtension) ExtensionID() uint16 {
	if e.CodePoint == 0 {
		return uExtensionALPS
	}
	return e.CodePoint
}

func (e *ApplicationSettingsExtension) apply(h *clientHelloMsg) error { return nil }
func (e *ApplicationSettingsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, e.ExtensionID(), func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, p := range e.Protocols {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(p)) })
			}
		})
	})
}

func (c *Conn) uALPS() *ApplicationSettingsExtension {
	if c.u == nil {
		return nil
	}
	for _, e := range c.u.spec.Extensions {
		if x, ok := e.(*ApplicationSettingsExtension); ok {
			return x
		}
	}
	return nil
}

// uServerEncryptedExtensions keeps the server's ALPS settings and
// record_size_limit from a raw EncryptedExtensions; malformed messages are
// left to Go's parser.
func (c *Conn) uServerEncryptedExtensions(data []byte) {
	if c.u == nil {
		return
	}
	exts, ok := uExtMap(cryptobyte.String(data[4:]))
	if !ok {
		return
	}
	if e := c.uALPS(); e != nil {
		c.u.alps = nil
		if body, ok := exts[e.ExtensionID()]; ok {
			c.u.alps = bytes.Clone(body)
		}
	}
	c.uNegotiateRecordSizeLimit(exts[uExtensionRecordSizeLimit])
}

type uClientEncryptedExtensionsMsg struct {
	id       uint16
	settings []byte
}

func (m *uClientEncryptedExtensionsMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			addExt(b, m.id, func(b *cryptobyte.Builder) { b.AddBytes(m.settings) })
		})
	})
	return b.Bytes()
}

func (m *uClientEncryptedExtensionsMsg) unmarshal([]byte) bool { return false }

// uSendClientEncryptedExtensions answers the server's ALPS with the client's settings.
func (hs *clientHandshakeStateTLS13) uSendClientEncryptedExtensions() error {
	c := hs.c
	if c.u == nil || c.u.alps == nil {
		return nil
	}
	e := c.uALPS()
	if c.clientProtocol == "" || !slices.Contains(e.Protocols, c.clientProtocol) {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent application settings for a protocol it did not negotiate from ours")
	}
	_, err := c.writeHandshakeRecord(&uClientEncryptedExtensionsMsg{id: e.ExtensionID(), settings: e.Settings[c.clientProtocol]}, hs.transcript)
	return err
}

// PeerApplicationSettings returns the server's ALPS settings, nil if it sent
// none.
func (c *Conn) PeerApplicationSettings() []byte {
	if c.u == nil {
		return nil
	}
	return bytes.Clone(c.u.alps)
}
