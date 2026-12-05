package wiredin

import "crypto/tls"

const (
	X448      tls.CurveID = 0x001e
	FFDHE2048 tls.CurveID = 0x0100
	FFDHE3072 tls.CurveID = 0x0101
	FFDHE4096 tls.CurveID = 0x0102
	FFDHE6144 tls.CurveID = 0x0103
	FFDHE8192 tls.CurveID = 0x0104
)

const (
	MLDSA44 tls.SignatureScheme = 0x0904
	MLDSA65 tls.SignatureScheme = 0x0905
	MLDSA87 tls.SignatureScheme = 0x0906
)
