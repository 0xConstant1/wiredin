package tls

import (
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
		}
	}
	if shares != nil {
		for _, g := range shares.Groups {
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
