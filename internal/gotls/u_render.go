package tls

import (
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

func (u *uState) marshal(m *clientHelloMsg, echInner bool) ([]byte, error) {
	var eb cryptobyte.Builder
	spec := u.spec.Extensions
	if role := u.echRole(m, echInner); role != uECHNone {
		m, spec = u.echView(m, role)
	}
	pad := -1
	var padding *PaddingExtension
	hasCookie := false
	cookieAfter := u.stack.HRRCookieAfter
	for _, e := range spec {
		if _, ok := e.(*CookieExtension); ok {
			cookieAfter = 0
		}
	}
	for _, e := range spec {
		switch e := e.(type) {
		case *PaddingExtension:
			done, _ := eb.Bytes()
			pad, padding = len(done), e
			continue
		case *CookieExtension:
			hasCookie = true
		case *SessionTicketExtension:
			if u.stack.NoTicketWithPSK && len(m.pskIdentities) > 0 {
				continue
			}
		case *PreSharedKeyExtension:
			if !hasCookie {
				renderCookie(&eb, m)
				hasCookie = true
			}
		}
		renderExt(&eb, e, m)
		if !hasCookie && cookieAfter != 0 && e.ExtensionID() == cookieAfter {
			renderCookie(&eb, m)
			hasCookie = true
		}
	}
	if !hasCookie {
		renderCookie(&eb, m)
	}
	exts, err := eb.Bytes()
	if err != nil {
		return nil, err
	}

	head := 4 + 2 + 32 + 1 + len(m.sessionId) + 2 + 2*len(m.cipherSuites) + 1 + len(m.compressionMethods) + 2
	if pad >= 0 {
		l, ok := padding.Length, padding.Length > 0
		if !ok {
			l, ok = uPaddingLen(head + len(exts))
		}
		if ok {
			var p cryptobyte.Builder
			addExt(&p, uExtensionPadding, func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, l)) })
			exts = slices.Insert(exts, pad, p.BytesOrPanic()...)
		}
	}

	b := cryptobyte.NewBuilder(make([]byte, 0, head+len(exts)))
	b.AddUint8(typeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(m.vers)
		addBytesWithLength(b, m.random, 32)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(m.sessionId) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, s := range m.cipherSuites {
				b.AddUint16(s)
			}
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(m.compressionMethods) })
		if len(exts) > 0 {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(exts) })
		}
	})
	return b.Bytes()
}

func renderExt(b *cryptobyte.Builder, e Extension, m *clientHelloMsg) {
	if w, ok := e.(wiredExtension); ok {
		w.render(b, m)
		return
	}
	f := e.(FixedExtension)
	addExt(b, f.ExtensionID(), func(b *cryptobyte.Builder) { b.AddBytes(f.ExtensionBody()) })
}

// uPaddingLen returns the padding BoringSSL adds to a hello of n bytes
// without it, and whether it adds any.
func uPaddingLen(n int) (int, bool) {
	if n <= 0xff || n >= 0x200 {
		return 0, false
	}
	if l := 0x200 - n; l >= 5 {
		return l - 4, true
	}
	return 1, true
}
