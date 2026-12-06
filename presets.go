package wiredin

import (
	"crypto/tls"
	"encoding/hex"
)

var chromeTrustAnchors, _ = hex.DecodeString("00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f")

// Chrome returns Chrome 158's TLS-over-TCP hello, as captured on Windows,
// with its extensions shuffled per connection and a BoringSSL stack.
func Chrome() Profile {
	return Profile{Name: "chrome", Spec: func() *ClientHelloSpec { return chromiumSpec(true) }, Stack: BoringSSL()}
}

// Edge returns Edge 158's hello, as captured on Windows: Chrome's without
// trust_anchors.
func Edge() Profile {
	return Profile{Name: "edge", Spec: func() *ClientHelloSpec { return chromiumSpec(false) }, Stack: BoringSSL()}
}

func chromiumSpec(trustAnchors bool) *ClientHelloSpec {
	exts := []Extension{
		&SNIExtension{},
		&ExtendedMasterSecretExtension{},
		&RenegotiationInfoExtension{},
		&SupportedCurvesExtension{Curves: []tls.CurveID{tls.CurveID(GREASE), tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}},
		&SupportedPointsExtension{Formats: []uint8{0}},
		&SessionTicketExtension{},
		&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
		&StatusRequestExtension{},
		&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
			tls.SignatureScheme(GREASE), MLDSA44, MLDSA65, MLDSA87,
			tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
			tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384, tls.PKCS1WithSHA384,
			tls.PSSWithSHA512, tls.PKCS1WithSHA512,
		}},
		&SCTExtension{},
		&KeyShareExtension{Groups: []tls.CurveID{tls.CurveID(GREASE), tls.X25519MLKEM768, tls.X25519}},
		&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
		&SupportedVersionsExtension{Versions: []uint16{GREASE, tls.VersionTLS13, tls.VersionTLS12}},
		&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionBrotli}},
		&ApplicationSettingsExtension{Protocols: []string{"h2"}},
		&GREASEECHExtension{
			CipherSuites:   []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}},
			PayloadLengths: []uint16{128, 160, 192, 224},
		},
		&CookieExtension{}, // BoringSSL permutes the HelloRetryRequest cookie too
	}
	if trustAnchors {
		exts = append(exts, &GenericExtension{ID: 0xca34, Data: chromeTrustAnchors})
	}
	exts = ShuffleChromeExtensions(exts)
	exts = append([]Extension{&GREASEExtension{}}, exts...)
	exts = append(exts, &GREASEExtension{}, &PreSharedKeyExtension{})
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			GREASE,
			tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions:         exts,
	}
}

// ChromeQUIC returns Chrome 158's hello over QUIC, as captured on Windows,
// with its extensions shuffled per connection and a BoringSSL stack. Use it
// with QUICClient; the transport parameters come from SetTransportParameters.
func ChromeQUIC() Profile {
	return Profile{Name: "chrome-quic", Spec: chromeQUICSpec, Stack: BoringSSL()}
}

func chromeQUICSpec() *ClientHelloSpec {
	exts := ShuffleChromeExtensions([]Extension{
		&SNIExtension{},
		&SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}},
		&ALPNExtension{Protocols: []string{"h3"}},
		&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
			tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384, tls.PKCS1WithSHA384,
			tls.PSSWithSHA512, tls.PKCS1WithSHA512, tls.PKCS1WithSHA1,
		}},
		&KeyShareExtension{Groups: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
		&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
		&SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
		&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionBrotli}},
		&ApplicationSettingsExtension{Protocols: []string{"h3"}},
		&GREASEECHExtension{
			CipherSuites:   []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}},
			PayloadLengths: []uint16{128, 160, 192, 224},
		},
		&QUICTransportParametersExtension{},
		&EarlyDataExtension{},
		&GenericExtension{ID: 0xca34, Data: chromeTrustAnchors},
		&CookieExtension{},
	})
	return &ClientHelloSpec{
		CipherSuites:       []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
		CompressionMethods: []uint8{0},
		Extensions:         append(exts, &PreSharedKeyExtension{}),
	}
}

// Firefox returns Firefox 161's hello, as captured on Windows, with an NSS
// stack.
func Firefox() Profile {
	return Profile{Name: "firefox", Spec: firefoxSpec, Stack: NSS()}
}

func firefoxSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []Extension{
			&SNIExtension{},
			&ExtendedMasterSecretExtension{},
			&RenegotiationInfoExtension{},
			&SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&SessionTicketExtension{},
			&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
			&StatusRequestExtension{},
			&DelegatedCredentialsExtension{Schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512, tls.ECDSAWithSHA1}},
			&SCTExtension{},
			&KeyShareExtension{Groups: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}},
			&SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
			&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512,
				tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512,
				tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512,
				tls.ECDSAWithSHA1, tls.PKCS1WithSHA1,
			}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&RecordSizeLimitExtension{Limit: 0x4001},
			&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionZlib, CertCompressionBrotli, CertCompressionZstd}},
			&GREASEECHExtension{
				CipherSuites:   []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}},
				PayloadLengths: []uint16{224},
			},
			&PreSharedKeyExtension{},
		},
	}
}

// Safari returns Safari 26's hello, as captured on iOS, where every browser
// sends it, with BoringSSL's stack; Safari's behaviour is unmeasured.
func Safari() Profile {
	return Profile{Name: "safari", Spec: safariSpec, Stack: BoringSSL()}
}

func safariSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			GREASE,
			tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			0xc008, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []Extension{
			&GREASEExtension{},
			&SNIExtension{},
			&ExtendedMasterSecretExtension{},
			&RenegotiationInfoExtension{},
			&SupportedCurvesExtension{Curves: []tls.CurveID{tls.CurveID(GREASE), tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
			&StatusRequestExtension{},
			&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
				tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384, tls.PSSWithSHA384, tls.PKCS1WithSHA384,
				tls.PSSWithSHA512, tls.PKCS1WithSHA512, tls.PKCS1WithSHA1,
			}},
			&SCTExtension{},
			&KeyShareExtension{Groups: []tls.CurveID{tls.CurveID(GREASE), tls.X25519MLKEM768, tls.X25519}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&SupportedVersionsExtension{Versions: []uint16{GREASE, tls.VersionTLS13, tls.VersionTLS12}},
			&CompressCertificateExtension{Algorithms: []CertCompressionAlgo{CertCompressionZlib}},
			&GREASEExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

// Android returns the hello of Android apps that use the platform's TLS
// (Conscrypt), as OkHttp does, captured on a current Android phone. Conscrypt
// is BoringSSL, so the stack is BoringSSL's without Chrome's own False Start
// and chain rule; Conscrypt's behaviour is unmeasured.
func Android() Profile {
	stack := BoringSSL()
	stack.FalseStart, stack.RejectBrainpoolChain = false, false
	return Profile{Name: "android", Spec: androidSpec, Stack: stack}
}

func androidSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{
			tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []Extension{
			&SNIExtension{},
			&ExtendedMasterSecretExtension{},
			&RenegotiationInfoExtension{},
			&SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&SessionTicketExtension{},
			&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
			&StatusRequestExtension{},
			&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
				tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384, tls.PKCS1WithSHA384,
				tls.PSSWithSHA512, tls.PKCS1WithSHA512, tls.PKCS1WithSHA1,
			}},
			&KeyShareExtension{Groups: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
			&PreSharedKeyExtension{},
		},
	}
}
