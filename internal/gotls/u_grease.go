package tls

import (
	"crypto/rand"
	stdtls "crypto/tls"
	"io"
	"math/big"
	"slices"
)

// GREASE in a spec's suites, groups, key shares, versions or signature
// algorithms stands for this connection's GREASE value there (RFC 8701).
const GREASE uint16 = 0x0a0a

// GREASEExtension is an empty extension with this connection's GREASE ID. A
// second one gets another ID and a one-byte body, as BoringSSL sends them.
type GREASEExtension struct{}

func (*GREASEExtension) ExtensionID() uint16   { return GREASE }
func (*GREASEExtension) ExtensionBody() []byte { return nil }

type uGrease struct{ cipher, group, ext1, ext2, version, sigalg uint16 }

func uDrawGrease(r io.Reader) (uGrease, error) {
	var b [6]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return uGrease{}, err
	}
	v := func(i int) uint16 {
		x := uint16(b[i]&0xf0 | 0x0a)
		return x<<8 | x
	}
	g := uGrease{v(0), v(1), v(2), v(3), v(4), v(5)}
	if g.ext2 == g.ext1 {
		g.ext2 ^= 0x1010
	}
	return g, nil
}

func uGreaseList[T ~uint16](in []T, v uint16) []T {
	out := slices.Clone(in)
	for i, x := range out {
		if isGREASEValue(uint16(x)) {
			out[i] = T(v)
		}
	}
	return out
}

func uSpecHasGREASE(s *ClientHelloSpec) bool {
	if slices.ContainsFunc(s.CipherSuites, isGREASEValue) {
		return true
	}
	isG := func(v stdtls.CurveID) bool { return isGREASEValue(uint16(v)) }
	isGS := func(v stdtls.SignatureScheme) bool { return isGREASEValue(uint16(v)) }
	for _, e := range s.Extensions {
		switch x := e.(type) {
		case *GREASEExtension:
			return true
		case *SupportedCurvesExtension:
			if slices.ContainsFunc(x.Curves, isG) {
				return true
			}
		case *KeyShareExtension:
			if slices.ContainsFunc(x.Groups, isG) {
				return true
			}
		case *SupportedVersionsExtension:
			if slices.ContainsFunc(x.Versions, isGREASEValue) {
				return true
			}
		case *SignatureAlgorithmsExtension:
			if slices.ContainsFunc(x.Schemes, isGS) {
				return true
			}
		case *SignatureAlgorithmsCertExtension:
			if slices.ContainsFunc(x.Schemes, isGS) {
				return true
			}
		}
	}
	return false
}

// uGreaseSpec is s with every GREASE placeholder set to g's values.
func uGreaseSpec(s *ClientHelloSpec, g uGrease) *ClientHelloSpec {
	out := &ClientHelloSpec{CipherSuites: uGreaseList(s.CipherSuites, g.cipher), CompressionMethods: s.CompressionMethods}
	n := 0
	for _, e := range s.Extensions {
		switch x := e.(type) {
		case *GREASEExtension:
			if n == 0 {
				e = &GenericExtension{ID: g.ext1}
			} else {
				e = &GenericExtension{ID: g.ext2, Data: []byte{0}}
			}
			n++
		case *SupportedCurvesExtension:
			e = &SupportedCurvesExtension{Curves: uGreaseList(x.Curves, g.group)}
		case *KeyShareExtension:
			e = &KeyShareExtension{Groups: uGreaseList(x.Groups, g.group)}
		case *SupportedVersionsExtension:
			e = &SupportedVersionsExtension{Versions: uGreaseList(x.Versions, g.version)}
		case *SignatureAlgorithmsExtension:
			e = &SignatureAlgorithmsExtension{Schemes: uGreaseList(x.Schemes, g.sigalg)}
		case *SignatureAlgorithmsCertExtension:
			e = &SignatureAlgorithmsCertExtension{Schemes: uGreaseList(x.Schemes, g.sigalg)}
		}
		out.Extensions = append(out.Extensions, e)
	}
	return out
}

// ShuffleChromeExtensions returns exts in a random order, as Chrome sends
// them, with GREASE, padding and pre_shared_key extensions left in place.
func ShuffleChromeExtensions(exts []Extension) []Extension {
	out := slices.Clone(exts)
	var idx []int
	for i, e := range out {
		switch e.(type) {
		case *GREASEExtension, *PaddingExtension, *PreSharedKeyExtension:
		default:
			idx = append(idx, i)
		}
	}
	for i := len(idx) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			panic(err)
		}
		k := int(j.Int64())
		out[idx[i]], out[idx[k]] = out[idx[k]], out[idx[i]]
	}
	return out
}
