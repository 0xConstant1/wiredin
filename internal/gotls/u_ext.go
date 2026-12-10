package tls

import (
	stdtls "crypto/tls"

	"golang.org/x/crypto/cryptobyte"
)

const uExtensionPadding uint16 = 21

type Extension interface {
	ExtensionID() uint16
}

// FixedExtension is an extension whose body does not depend on the handshake.
type FixedExtension interface {
	Extension
	ExtensionBody() []byte
}

type wiredExtension interface {
	Extension
	apply(h *clientHelloMsg) error
	render(b *cryptobyte.Builder, h *clientHelloMsg)
}

type SNIExtension struct{}

func (*SNIExtension) ExtensionID() uint16 { return extensionServerName }

type StatusRequestExtension struct{}

func (*StatusRequestExtension) ExtensionID() uint16 { return extensionStatusRequest }

type SupportedCurvesExtension struct{ Curves []stdtls.CurveID }

func (*SupportedCurvesExtension) ExtensionID() uint16 { return extensionSupportedCurves }

type SupportedPointsExtension struct{ Formats []uint8 }

func (*SupportedPointsExtension) ExtensionID() uint16 { return extensionSupportedPoints }

type SignatureAlgorithmsExtension struct{ Schemes []stdtls.SignatureScheme }

func (*SignatureAlgorithmsExtension) ExtensionID() uint16 { return extensionSignatureAlgorithms }

type ALPNExtension struct{ Protocols []string }

func (*ALPNExtension) ExtensionID() uint16 { return extensionALPN }

// PaddingExtension pads the hello the way BoringSSL does.
// PaddingExtension pads the hello with Length zero bytes, or as BoringSSL
// does when Length is 0: up to 512 bytes when the hello is between 256 and
// 511 bytes long.
type PaddingExtension struct {
	Length int
}

func (*PaddingExtension) ExtensionID() uint16 { return uExtensionPadding }

type ExtendedMasterSecretExtension struct{}

func (*ExtendedMasterSecretExtension) ExtensionID() uint16 { return extensionExtendedMasterSecret }

type SessionTicketExtension struct{}

func (*SessionTicketExtension) ExtensionID() uint16 { return extensionSessionTicket }

// PreSharedKeyExtension carries a resumed session; it is omitted when there is none.
type PreSharedKeyExtension struct{}

func (*PreSharedKeyExtension) ExtensionID() uint16 { return extensionPreSharedKey }

type SupportedVersionsExtension struct{ Versions []uint16 }

func (*SupportedVersionsExtension) ExtensionID() uint16 { return extensionSupportedVersions }

// CookieExtension places the HelloRetryRequest cookie; it is omitted when there is none.
type CookieExtension struct{}

func (*CookieExtension) ExtensionID() uint16 { return extensionCookie }

type PSKKeyExchangeModesExtension struct{ Modes []uint8 }

func (*PSKKeyExchangeModesExtension) ExtensionID() uint16 { return extensionPSKModes }

type SignatureAlgorithmsCertExtension struct{ Schemes []stdtls.SignatureScheme }

func (*SignatureAlgorithmsCertExtension) ExtensionID() uint16 {
	return extensionSignatureAlgorithmsCert
}

type KeyShareExtension struct {
	Groups []stdtls.CurveID
	// ReuseX25519 sends, in an X25519 share that follows an X25519MLKEM768
	// one, the hybrid's X25519 key, as NSS and Go do. Unset, every share has
	// its own key, as BoringSSL, Apple's stack and OpenSSL do.
	ReuseX25519 bool
}

func (*KeyShareExtension) ExtensionID() uint16 { return extensionKeyShare }

// EncryptThenMACExtension offers encrypt_then_mac (RFC 7366) for CBC suites.
type EncryptThenMACExtension struct{}

func (*EncryptThenMACExtension) ExtensionID() uint16 { return uExtensionEncryptThenMAC }

type RenegotiationInfoExtension struct{}

// PostHandshakeAuthExtension offers TLS 1.3 post-handshake client
// authentication; a CertificateRequest after the handshake is answered with
// an empty Certificate, as OpenSSL does without a client certificate.
type PostHandshakeAuthExtension struct{}

func (*PostHandshakeAuthExtension) ExtensionID() uint16 { return uExtensionPostHandshakeAuth }

func (*RenegotiationInfoExtension) ExtensionID() uint16 { return extensionRenegotiationInfo }

type SCTExtension struct{}

func (*SCTExtension) ExtensionID() uint16 { return extensionSCT }

type GenericExtension struct {
	ID   uint16
	Data []byte
}

func (e *GenericExtension) ExtensionID() uint16   { return e.ID }
func (e *GenericExtension) ExtensionBody() []byte { return e.Data }
