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
	GenericExtension                 = gotls.GenericExtension
)
