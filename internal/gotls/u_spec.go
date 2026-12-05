package tls

import (
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"slices"
)

type ClientHelloSpec struct {
	CipherSuites       []uint16
	CompressionMethods []uint8 // nil means {0}
	Extensions         []Extension
}

func (s *ClientHelloSpec) Validate() error {
	if len(s.CipherSuites) == 0 {
		return errors.New("tls: spec has no CipherSuites")
	}
	seen := map[uint16]bool{}
	var curves *SupportedCurvesExtension
	var shares *KeyShareExtension
	for i, e := range s.Extensions {
		_, wired := e.(wiredExtension)
		_, fixed := e.(FixedExtension)
		if !wired && !fixed {
			return fmt.Errorf("tls: spec extension %T has no body", e)
		}
		id := e.ExtensionID()
		if seen[id] {
			return fmt.Errorf("tls: spec extension %T duplicates extension %d", e, id)
		}
		seen[id] = true
		switch e := e.(type) {
		case *PreSharedKeyExtension:
			if i != len(s.Extensions)-1 {
				return fmt.Errorf("tls: spec extension %T must be last", e)
			}
		case *SupportedCurvesExtension:
			curves = e
		case *KeyShareExtension:
			shares = e
		case *SupportedVersionsExtension:
			if !slices.ContainsFunc(e.Versions, func(v uint16) bool { return !isGREASEValue(v) }) {
				return fmt.Errorf("tls: spec extension %T offers no real version", e)
			}
		}
	}
	if shares != nil {
		seenGroup := map[stdtls.CurveID]bool{}
		for _, g := range shares.Groups {
			if seenGroup[g] {
				return fmt.Errorf("tls: spec extension %T shares group %v twice", shares, g)
			}
			seenGroup[g] = true
			if curves == nil || !slices.Contains(curves.Curves, g) {
				return fmt.Errorf("tls: spec extension %T shares group %v that SupportedCurvesExtension does not offer", shares, g)
			}
		}
	}
	return nil
}

func (s *ClientHelloSpec) versions() (min, max uint16) {
	for _, e := range s.Extensions {
		v, ok := e.(*SupportedVersionsExtension)
		if !ok {
			continue
		}
		for _, ver := range v.Versions {
			if isGREASEValue(ver) {
				continue
			}
			if min == 0 || ver < min {
				min = ver
			}
			if ver > max {
				max = ver
			}
		}
	}
	if max == 0 {
		return VersionTLS10, VersionTLS12
	}
	return min, max
}

func isGREASEValue(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// StockCurves returns the spec's offered groups that Go implements, in order.
func (s *ClientHelloSpec) StockCurves() []CurveID {
	var out []CurveID
	for _, e := range s.Extensions {
		if c, ok := e.(*SupportedCurvesExtension); ok {
			for _, id := range curveIDs(c.Curves) {
				if _, err := keyExchangeForCurveID(id); err == nil {
					out = append(out, id)
				}
			}
		}
	}
	return out
}

// Versions returns the lowest and highest version the spec offers.
func (s *ClientHelloSpec) Versions() (min, max uint16) { return s.versions() }

// ALPN returns the protocols the spec offers.
func (s *ClientHelloSpec) ALPN() []string {
	for _, e := range s.Extensions {
		if a, ok := e.(*ALPNExtension); ok {
			return slices.Clone(a.Protocols)
		}
	}
	return nil
}
