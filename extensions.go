package wiredin

import gotls "github.com/0xConstant1/wiredin/internal/gotls"

type (
	ClientHelloSpec = gotls.ClientHelloSpec

	Extension      = gotls.Extension
	FixedExtension = gotls.FixedExtension

	SNIExtension                     = gotls.SNIExtension
	StatusRequestExtension           = gotls.StatusRequestExtension
	SupportedCurvesExtension         = gotls.SupportedCurvesExtension
	SupportedPointsExtension         = gotls.SupportedPointsExtension
	SignatureAlgorithmsExtension     = gotls.SignatureAlgorithmsExtension
	ALPNExtension                    = gotls.ALPNExtension
	PaddingExtension                 = gotls.PaddingExtension
	ExtendedMasterSecretExtension    = gotls.ExtendedMasterSecretExtension
	SessionTicketExtension           = gotls.SessionTicketExtension
	PreSharedKeyExtension            = gotls.PreSharedKeyExtension
	SupportedVersionsExtension       = gotls.SupportedVersionsExtension
	CookieExtension                  = gotls.CookieExtension
	PSKKeyExchangeModesExtension     = gotls.PSKKeyExchangeModesExtension
	SignatureAlgorithmsCertExtension = gotls.SignatureAlgorithmsCertExtension
	KeyShareExtension                = gotls.KeyShareExtension
	RenegotiationInfoExtension       = gotls.RenegotiationInfoExtension
	EncryptThenMACExtension          = gotls.EncryptThenMACExtension
	PostHandshakeAuthExtension       = gotls.PostHandshakeAuthExtension
	RecordSizeLimitExtension         = gotls.RecordSizeLimitExtension
	DelegatedCredentialsExtension    = gotls.DelegatedCredentialsExtension
	GenericExtension                 = gotls.GenericExtension
	GREASEExtension                  = gotls.GREASEExtension
	GREASEECHExtension               = gotls.GREASEECHExtension // real ECH when Config.EncryptedClientHelloConfigList is set
	HPKESymmetricCipherSuite         = gotls.HPKESymmetricCipherSuite
	SCTExtension                     = gotls.SCTExtension
	CompressCertificateExtension     = gotls.CompressCertificateExtension
	CertCompressionAlgo              = gotls.CertCompressionAlgo
	ApplicationSettingsExtension     = gotls.ApplicationSettingsExtension
	QUICTransportParametersExtension = gotls.QUICTransportParametersExtension
	EarlyDataExtension               = gotls.EarlyDataExtension
)

// GREASE in a spec list stands for the connection's GREASE value there.
const GREASE = gotls.GREASE

// ShuffleChromeExtensions returns exts in a random order, as Chrome sends
// them, with GREASE, padding and pre_shared_key extensions left in place.
func ShuffleChromeExtensions(exts []Extension) []Extension {
	return gotls.ShuffleChromeExtensions(exts)
}

const (
	CertCompressionZlib   = gotls.CertCompressionZlib
	CertCompressionBrotli = gotls.CertCompressionBrotli
	CertCompressionZstd   = gotls.CertCompressionZstd
)

// ParseClientHello returns a spec that renders raw's shape: GREASE values
// become GREASE, extensions the handshake negotiates with get their types and
// the rest keep their bytes. raw is one or more TLS records or a bare
// handshake message; per-connection values (random, key shares, ECH payload,
// session ID, server name) are not kept.
func ParseClientHello(raw []byte) (*ClientHelloSpec, error) { return gotls.ParseClientHello(raw) }
