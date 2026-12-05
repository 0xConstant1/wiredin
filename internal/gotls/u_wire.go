package tls

import (
	stdtls "crypto/tls"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

func curveIDs(in []stdtls.CurveID) []CurveID {
	out := make([]CurveID, len(in))
	for i, c := range in {
		out[i] = CurveID(c)
	}
	return out
}

func schemes(in []stdtls.SignatureScheme) []SignatureScheme {
	out := make([]SignatureScheme, len(in))
	for i, s := range in {
		out[i] = SignatureScheme(s)
	}
	return out
}

func addExt(b *cryptobyte.Builder, id uint16, body func(*cryptobyte.Builder)) {
	b.AddUint16(id)
	b.AddUint16LengthPrefixed(body)
}

func (e *SNIExtension) apply(h *clientHelloMsg) error { return nil }
func (e *SNIExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	if h.serverName == "" {
		return
	}
	addExt(b, extensionServerName, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(0)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes([]byte(h.serverName))
			})
		})
	})
}

func (e *StatusRequestExtension) apply(h *clientHelloMsg) error {
	h.ocspStapling = true
	return nil
}
func (e *StatusRequestExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionStatusRequest, func(b *cryptobyte.Builder) {
		b.AddUint8(1)
		b.AddUint16(0)
		b.AddUint16(0)
	})
}

func (e *SupportedCurvesExtension) apply(h *clientHelloMsg) error {
	h.supportedCurves = curveIDs(e.Curves)
	return nil
}
func (e *SupportedCurvesExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionSupportedCurves, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, c := range e.Curves {
				b.AddUint16(uint16(c))
			}
		})
	})
}

func (e *SupportedPointsExtension) apply(h *clientHelloMsg) error {
	h.supportedPoints = slices.Clone(e.Formats)
	return nil
}
func (e *SupportedPointsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionSupportedPoints, func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Formats) })
	})
}

func renderSchemes(b *cryptobyte.Builder, id uint16, s []stdtls.SignatureScheme) {
	addExt(b, id, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, s := range s {
				b.AddUint16(uint16(s))
			}
		})
	})
}

func (e *SignatureAlgorithmsExtension) apply(h *clientHelloMsg) error {
	h.supportedSignatureAlgorithms = schemes(e.Schemes)
	return nil
}
func (e *SignatureAlgorithmsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	renderSchemes(b, extensionSignatureAlgorithms, e.Schemes)
}

func (e *SignatureAlgorithmsCertExtension) apply(h *clientHelloMsg) error {
	h.supportedSignatureAlgorithmsCert = schemes(e.Schemes)
	return nil
}
func (e *SignatureAlgorithmsCertExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	renderSchemes(b, extensionSignatureAlgorithmsCert, e.Schemes)
}

func (e *ALPNExtension) apply(h *clientHelloMsg) error {
	h.alpnProtocols = slices.Clone(e.Protocols)
	return nil
}
func (e *ALPNExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionALPN, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, p := range e.Protocols {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(p)) })
			}
		})
	})
}

func (e *PaddingExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *PaddingExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *ExtendedMasterSecretExtension) apply(h *clientHelloMsg) error {
	h.extendedMasterSecret = true
	return nil
}
func (e *ExtendedMasterSecretExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionExtendedMasterSecret, func(*cryptobyte.Builder) {})
}

func (e *SessionTicketExtension) apply(h *clientHelloMsg) error {
	h.ticketSupported = true
	return nil
}
func (e *SessionTicketExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionSessionTicket, func(b *cryptobyte.Builder) { b.AddBytes(h.sessionTicket) })
}

func (e *PreSharedKeyExtension) apply(h *clientHelloMsg) error { return nil }
func (e *PreSharedKeyExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	if len(h.pskIdentities) == 0 {
		return
	}
	addExt(b, extensionPreSharedKey, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, psk := range h.pskIdentities {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(psk.label) })
				b.AddUint32(psk.obfuscatedTicketAge)
			}
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, binder := range h.pskBinders {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(binder) })
			}
		})
	})
}

func (e *SupportedVersionsExtension) apply(h *clientHelloMsg) error {
	h.supportedVersions = slices.DeleteFunc(slices.Clone(e.Versions), isGREASEValue)
	return nil
}
func (e *SupportedVersionsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionSupportedVersions, func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, v := range e.Versions {
				b.AddUint16(v)
			}
		})
	})
}

func (e *CookieExtension) apply(h *clientHelloMsg) error { return nil }
func (e *CookieExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	renderCookie(b, h)
}

func renderCookie(b *cryptobyte.Builder, h *clientHelloMsg) {
	if len(h.cookie) == 0 {
		return
	}
	addExt(b, extensionCookie, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(h.cookie) })
	})
}

func (e *PSKKeyExchangeModesExtension) apply(h *clientHelloMsg) error {
	h.pskModes = slices.Clone(e.Modes)
	return nil
}
func (e *PSKKeyExchangeModesExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionPSKModes, func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Modes) })
	})
}

func (e *KeyShareExtension) apply(h *clientHelloMsg) error { return nil }
func (e *KeyShareExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionKeyShare, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, ks := range h.keyShares {
				b.AddUint16(uint16(ks.group))
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ks.data) })
			}
		})
	})
}

func (e *RenegotiationInfoExtension) apply(h *clientHelloMsg) error {
	h.secureRenegotiationSupported = true
	return nil
}
func (e *RenegotiationInfoExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionRenegotiationInfo, func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(h.secureRenegotiation) })
	})
}

func (e *EncryptThenMACExtension) apply(h *clientHelloMsg) error { return nil }
func (e *EncryptThenMACExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, uExtensionEncryptThenMAC, func(*cryptobyte.Builder) {})
}

func (e *PostHandshakeAuthExtension) apply(h *clientHelloMsg) error { return nil }
func (e *PostHandshakeAuthExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, uExtensionPostHandshakeAuth, func(*cryptobyte.Builder) {})
}

func (e *SCTExtension) apply(h *clientHelloMsg) error {
	h.scts = true
	return nil
}
func (e *SCTExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	addExt(b, extensionSCT, func(*cryptobyte.Builder) {})
}
