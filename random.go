package wiredin

import (
	"crypto/rand"
	"crypto/tls"
	mrand "math/rand/v2"
)

// Seed picks one randomized hello shape.
type Seed [32]byte

// NewSeed returns a random Seed.
func NewSeed() (Seed, error) {
	var s Seed
	_, err := rand.Read(s[:])
	return s, err
}

// Randomized returns a profile whose hello shape is drawn from seed: the same
// seed always gives the same shape. It always offers TLS 1.3, leads its
// groups and key shares with X25519MLKEM768, and offers h2 and http/1.1 by
// ALPN when alpn is set.
func Randomized(seed Seed, alpn bool) Profile {
	return Profile{Name: "randomized", Spec: func() *ClientHelloSpec { return randomSpec(seed, alpn) }}
}

func randomSpec(seed Seed, alpn bool) *ClientHelloSpec {
	r := mrand.New(mrand.NewChaCha8(seed))
	coin := func() bool { return r.IntN(2) == 0 }
	subset := func(n int) []int {
		p := r.Perm(n)
		return p[:1+r.IntN(n)]
	}

	tls12 := coin()
	var suites []uint16
	tls13Suites := []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
	for _, i := range subset(len(tls13Suites)) {
		suites = append(suites, tls13Suites[i])
	}
	if tls12 {
		ecdhe := []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		}
		ecdsa, rsa := false, false
		for _, i := range subset(len(ecdhe)) {
			suites = append(suites, ecdhe[i])
			ecdsa, rsa = ecdsa || i%2 == 0, rsa || i%2 == 1
		}
		// One of each key type, so a TLS 1.2 server with either certificate agrees.
		if !ecdsa {
			suites = append(suites, ecdhe[2*r.IntN(3)])
		}
		if !rsa {
			suites = append(suites, ecdhe[2*r.IntN(3)+1])
		}
	}

	// X25519MLKEM768 leads, as in every current browser; REALITY's server
	// refuses a hello that puts another group's share before it.
	groups := []tls.CurveID{tls.X25519MLKEM768}
	others := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	for _, i := range r.Perm(len(others))[:r.IntN(len(others)+1)] {
		groups = append(groups, others[i])
	}
	if tls12 && len(groups) == 1 {
		groups = append(groups, tls.X25519)
	}
	shares := groups[:1]
	if len(groups) > 1 && groups[1] == tls.X25519 && coin() {
		shares = groups[:2]
	}

	schemes := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA256, tls.PKCS1WithSHA256}
	for _, s := range []tls.SignatureScheme{
		tls.ECDSAWithP521AndSHA512, tls.PSSWithSHA384, tls.PSSWithSHA512,
		tls.PKCS1WithSHA384, tls.PKCS1WithSHA512, tls.Ed25519, tls.PKCS1WithSHA1, tls.ECDSAWithSHA1,
	} {
		if coin() {
			schemes = append(schemes, s)
		}
	}
	r.Shuffle(len(schemes), func(i, j int) { schemes[i], schemes[j] = schemes[j], schemes[i] })

	versions := []uint16{tls.VersionTLS13}
	if tls12 {
		versions = append(versions, tls.VersionTLS12)
	}
	exts := []Extension{
		&SNIExtension{},
		&SupportedCurvesExtension{Curves: groups},
		&SignatureAlgorithmsExtension{Schemes: schemes},
		&SupportedVersionsExtension{Versions: versions},
		&KeyShareExtension{Groups: shares},
		&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
	}
	if tls12 {
		exts = append(exts, &SupportedPointsExtension{Formats: []uint8{0}})
	}
	if alpn {
		exts = append(exts, &ALPNExtension{Protocols: []string{"h2", "http/1.1"}})
	}
	for _, e := range []Extension{
		&ExtendedMasterSecretExtension{}, &RenegotiationInfoExtension{}, &SessionTicketExtension{},
		&SCTExtension{}, &StatusRequestExtension{},
	} {
		if coin() {
			exts = append(exts, e)
		}
	}
	r.Shuffle(len(exts), func(i, j int) { exts[i], exts[j] = exts[j], exts[i] })
	if coin() {
		exts = append(exts, &PaddingExtension{})
	}
	exts = append(exts, &PreSharedKeyExtension{})
	return &ClientHelloSpec{CipherSuites: suites, CompressionMethods: []uint8{0}, Extensions: exts}
}
