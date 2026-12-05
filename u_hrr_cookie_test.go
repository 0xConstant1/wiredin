package tls

import (
	"testing"
)

func TestInsertHRRCookie(t *testing.T) {
	exts := []TLSExtension{
		&SNIExtension{}, &SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
		&PSKKeyExchangeModesExtension{Modes: []uint8{PskModeDHE}},
		&KeyShareExtension{}, &UtlsPaddingExtension{WillPad: true, PaddingLen: 1}, &UtlsPreSharedKeyExtension{},
	}
	ids := func(es []TLSExtension) []uint16 {
		var out []uint16
		for _, e := range es {
			if _, ok := e.(*CookieExtension); ok {
				out = append(out, extensionCookie)
				continue
			}
			out = append(out, extensionID(e))
		}
		return out
	}
	cookie := &CookieExtension{Cookie: []byte{1}}
	// Default: after key_share (OpenSSL, BoringSSL).
	got := ids(insertHRRCookie(exts, cookie, 0))
	if got[4] != extensionCookie {
		t.Fatalf("default: %v", got)
	}
	// SunJSSE: after supported_versions.
	got = ids(insertHRRCookie(exts, cookie, extensionSupportedVersions))
	if got[2] != extensionCookie {
		t.Fatalf("after supported_versions: %v", got)
	}
	// Absent anchor: last, before padding and pre_shared_key.
	got = ids(insertHRRCookie(exts, cookie, 0xfe00))
	if got[4] != extensionCookie {
		t.Fatalf("no anchor: %v", got)
	}
}
