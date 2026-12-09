package tls

import "golang.org/x/crypto/cryptobyte"

func (u *uState) marshal(m *clientHelloMsg, echInner bool) ([]byte, error) {
	var exts [][]byte
	var err error
	add := func(render func(*cryptobyte.Builder)) {
		if err == nil {
			exts, err = appendExt(exts, render)
		}
	}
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
			pad, padding = len(exts), e
			continue
		case *CookieExtension:
			hasCookie = true
		case *PreSharedKeyExtension:
			if !hasCookie {
				add(func(b *cryptobyte.Builder) { renderCookie(b, m) })
				hasCookie = true
			}
		}
		add(func(b *cryptobyte.Builder) { renderExt(b, e, m) })
		if !hasCookie && cookieAfter != 0 && e.ExtensionID() == cookieAfter {
			add(func(b *cryptobyte.Builder) { renderCookie(b, m) })
			hasCookie = true
		}
	}
	if !hasCookie {
		add(func(b *cryptobyte.Builder) { renderCookie(b, m) })
	}
	if err != nil {
		return nil, err
	}

	if pad >= 0 {
		n := 4 + 2 + 32 + 1 + len(m.sessionId) + 2 + 2*len(m.cipherSuites) + 1 + len(m.compressionMethods) + 2
		for _, e := range exts {
			n += len(e)
		}
		l, ok := padding.Length, padding.Length > 0
		if !ok {
			l, ok = uPaddingLen(n)
		}
		if ok {
			var b cryptobyte.Builder
			addExt(&b, uExtensionPadding, func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, l)) })
			p := b.BytesOrPanic()
			exts = append(exts[:pad], append([][]byte{p}, exts[pad:]...)...)
		}
	}

	var b cryptobyte.Builder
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
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, e := range exts {
					b.AddBytes(e)
				}
			})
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

// appendExt renders one extension on its own, dropping it when it renders nothing.
func appendExt(exts [][]byte, render func(*cryptobyte.Builder)) ([][]byte, error) {
	var b cryptobyte.Builder
	render(&b)
	out, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return exts, nil
	}
	return append(exts, out), nil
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
