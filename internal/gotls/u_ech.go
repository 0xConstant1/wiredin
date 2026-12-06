package tls

import (
	"bytes"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

type uECHRole int

const (
	uECHNone uECHRole = iota
	uECHInner
	uECHEncoded
	uECHOuter
)

func (u *uState) echRole(m *clientHelloMsg, echInner bool) uECHRole {
	switch {
	case echInner:
		return uECHEncoded
	case !u.ech:
		return uECHNone
	case bytes.Equal(m.encryptedClientHello, []byte{byte(innerECHExt)}):
		return uECHInner
	}
	return uECHOuter
}

// BoringSSL leaves the TLS 1.2-only extensions out of the inner hello.
var uECHInnerOmits = []uint16{
	extensionExtendedMasterSecret, extensionRenegotiationInfo, extensionSupportedPoints,
	extensionSessionTicket, 13172, uExtensionPadding,
}

// uECHCompressed reports whether the inner hello takes e from the outer.
func uECHCompressed(e Extension) bool {
	switch e.ExtensionID() {
	case extensionServerName, extensionEncryptedClientHello, extensionPreSharedKey, extensionCookie, extensionEarlyData:
		return false
	case extensionSupportedVersions:
		sv, ok := e.(*SupportedVersionsExtension)
		return ok && !slices.ContainsFunc(sv.Versions, uECHDropsVersion)
	}
	return true
}

// uECHDropsVersion reports whether the inner hello leaves v out.
func uECHDropsVersion(v uint16) bool { return !isGREASEValue(v) && v != VersionTLS13 }

// echView returns the hello and extensions a role renders: the inner keeps
// its uncompressed extensions in order, then the compressed ones, then PSK;
// the encoded inner names the compressed ones in a single ech_outer_extensions.
func (u *uState) echView(m *clientHelloMsg, role uECHRole) (*clientHelloMsg, []Extension) {
	v := *m
	var exts, compressed []Extension
	var psk Extension
	hasCookie := false
	for _, e := range u.spec.Extensions {
		if role == uECHOuter {
			// The outer has no PSK, so it cannot offer early data.
			if id := e.ExtensionID(); id != extensionPreSharedKey && id != extensionEarlyData {
				exts = append(exts, e)
			}
			continue
		}
		id := e.ExtensionID()
		switch {
		case slices.Contains(uECHInnerOmits, id):
			continue
		case id == extensionPreSharedKey:
			psk = e
			continue
		case id == extensionCookie:
			hasCookie = true
		}
		c := uECHCompressed(e)
		if sv, ok := e.(*SupportedVersionsExtension); ok {
			e = &SupportedVersionsExtension{Versions: slices.DeleteFunc(slices.Clone(sv.Versions), uECHDropsVersion)}
		}
		if c {
			// ech_outer_extensions may only name what the outer carries.
			var b cryptobyte.Builder
			if renderExt(&b, e, m); len(b.BytesOrPanic()) > 0 {
				compressed = append(compressed, e)
			}
		} else {
			exts = append(exts, e)
		}
	}
	if role == uECHOuter {
		// A TLS 1.2 ticket would tie the outer to the inner's server.
		v.sessionTicket = nil
		return &v, exts
	}
	if !hasCookie {
		exts = append(exts, &CookieExtension{})
	}
	// BoringSSL's inner hello offers TLS 1.3 suites and GREASE only.
	v.cipherSuites = slices.DeleteFunc(slices.Clone(m.cipherSuites), func(id uint16) bool {
		return cipherSuiteTLS13ByID(id) == nil && !isGREASEValue(id)
	})
	if role == uECHEncoded {
		v.sessionId = nil
		if len(compressed) > 0 {
			var b cryptobyte.Builder
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, e := range compressed {
					b.AddUint16(e.ExtensionID())
				}
			})
			compressed = []Extension{&GenericExtension{ID: extensionECHOuterExtensions, Data: b.BytesOrPanic()}}
		}
	}
	exts = append(exts, compressed...)
	if psk != nil {
		exts = append(exts, psk)
	}
	return &v, exts
}
