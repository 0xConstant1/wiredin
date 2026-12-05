package wiredin

// TLS 1.2 cipher suites crypto/tls doesn't implement. A profile offers them
// by listing them in ClientHelloSpec.CipherSuites.
const (
	TLS_RSA_WITH_AES_256_CBC_SHA256           uint16 = 0x003d
	TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384   uint16 = 0xc024
	TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384     uint16 = 0xc028
	TLS_DHE_RSA_WITH_AES_128_GCM_SHA256       uint16 = 0x009e
	TLS_DHE_RSA_WITH_AES_256_GCM_SHA384       uint16 = 0x009f
	TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 uint16 = 0xccaa
	TLS_DHE_RSA_WITH_AES_128_CBC_SHA256       uint16 = 0x0067
	TLS_DHE_RSA_WITH_AES_256_CBC_SHA256       uint16 = 0x006b
	TLS_DHE_RSA_WITH_AES_128_CBC_SHA          uint16 = 0x0033
	TLS_DHE_RSA_WITH_AES_256_CBC_SHA          uint16 = 0x0039
)
