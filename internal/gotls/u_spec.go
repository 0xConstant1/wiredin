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
	// NoSessionID sends an empty legacy_session_id where Go sends 32 random
	// bytes, except with a TLS 1.2 session ticket, whose resumption the
	// server signals by echoing the session ID.
	NoSessionID bool
	// ShuffleExtensions sends the extensions in a new random order on each
	// connection, as Chrome does, keeping GREASE, padding and pre_shared_key
	// in place.
	ShuffleExtensions bool
}

func (s *ClientHelloSpec) Validate() error {
	if len(s.CipherSuites) == 0 {
		return errors.New("tls: spec has no CipherSuites")
	}
	var seen [1 << 16 / 64]uint64 // a bit per extension ID
	greaseExts := 0
	var curves *SupportedCurvesExtension
	var shares *KeyShareExtension
	for i, e := range s.Extensions {
		_, wired := e.(wiredExtension)
		_, fixed := e.(FixedExtension)
		if !wired && !fixed {
			return fmt.Errorf("tls: spec extension %T has no body", e)
		}
		id := e.ExtensionID()
		if !wired {
			if name, ok := negotiatedIDs[id]; ok {
				return fmt.Errorf("tls: spec extension %T carries extension %d, which needs %s", e, id, name)
			}
		}
		if _, ok := e.(*GenericExtension); ok && isGREASEValue(id) {
			return fmt.Errorf("tls: spec extension %T carries GREASE ID %#04x; use GREASEExtension", e, id)
		}
		if a, ok := e.(*ApplicationSettingsExtension); ok && a.CodePoint != 0 && a.CodePoint != uExtensionALPS && a.CodePoint != uExtensionALPSOld {
			return fmt.Errorf("tls: spec extension %T has code point %d; ALPS uses %d or %d", e, a.CodePoint, uExtensionALPS, uExtensionALPSOld)
		}
		if p, ok := e.(*PaddingExtension); ok && (p.Length < 0 || p.Length > 0xffff) {
			return fmt.Errorf("tls: spec extension %T has length %d, outside 0 to 65535", e, p.Length)
		}
		if r, ok := e.(*RecordSizeLimitExtension); ok && r.Limit < 64 {
			return fmt.Errorf("tls: spec extension %T has limit %d, below 64", e, r.Limit)
		}
		if _, ok := e.(*GREASEExtension); ok {
			if greaseExts++; greaseExts > 2 {
				return errors.New("tls: spec has more than two GREASE extensions")
			}
			continue
		}
		if seen[id/64]&(1<<(id%64)) != 0 && !isGREASEValue(id) {
			return fmt.Errorf("tls: spec extension %T duplicates extension %d", e, id)
		}
		seen[id/64] |= 1 << (id % 64)
		switch e := e.(type) {
		case *PreSharedKeyExtension:
			if i != len(s.Extensions)-1 {
				return fmt.Errorf("tls: spec extension %T must be last", e)
			}
		case *SupportedCurvesExtension:
			curves = e
		case *KeyShareExtension:
			shares = e
		case *CompressCertificateExtension:
			if err := e.validate(); err != nil {
				return err
			}
		case *GREASEECHExtension:
			if err := e.validate(); err != nil {
				return err
			}
		case *SupportedVersionsExtension:
			if !slices.ContainsFunc(e.Versions, func(v uint16) bool { return !isGREASEValue(v) }) {
				return fmt.Errorf("tls: spec extension %T offers no real version", e)
			}
		}
	}
	if shares != nil && len(shares.Groups) == 0 {
		if _, max := s.versions(); max >= VersionTLS13 {
			return fmt.Errorf("tls: spec extension %T has no groups; a TLS 1.3 client must send a key share", shares)
		}
	}
	if shares != nil {
		for i, g := range shares.Groups {
			if slices.Contains(shares.Groups[:i], g) {
				return fmt.Errorf("tls: spec extension %T shares group %v twice", shares, g)
			}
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

// SpecVersions returns the lowest and highest version s offers.
func SpecVersions(s *ClientHelloSpec) (min, max uint16) { return s.versions() }

// SpecALPN returns the protocols s offers.
func SpecALPN(s *ClientHelloSpec) []string {
	for _, e := range s.Extensions {
		if a, ok := e.(*ALPNExtension); ok {
			return slices.Clone(a.Protocols)
		}
	}
	return nil
}

// negotiatedIDs are extensions Go negotiates with, so they need their wired type.
var negotiatedIDs = map[uint16]string{
	extensionServerName:              "SNIExtension",
	extensionStatusRequest:           "StatusRequestExtension",
	extensionSupportedCurves:         "SupportedCurvesExtension",
	extensionSupportedPoints:         "SupportedPointsExtension",
	extensionSignatureAlgorithms:     "SignatureAlgorithmsExtension",
	extensionALPN:                    "ALPNExtension",
	uExtensionPadding:                "PaddingExtension",
	extensionExtendedMasterSecret:    "ExtendedMasterSecretExtension",
	extensionSessionTicket:           "SessionTicketExtension",
	extensionPreSharedKey:            "PreSharedKeyExtension",
	extensionSupportedVersions:       "SupportedVersionsExtension",
	extensionCookie:                  "CookieExtension",
	extensionPSKModes:                "PSKKeyExchangeModesExtension",
	extensionSignatureAlgorithmsCert: "SignatureAlgorithmsCertExtension",
	extensionKeyShare:                "KeyShareExtension",
	extensionRenegotiationInfo:       "RenegotiationInfoExtension",
	uExtensionEncryptThenMAC:         "EncryptThenMACExtension",
	uExtensionPostHandshakeAuth:      "PostHandshakeAuthExtension",
	extensionSCT:                     "SCTExtension",
	uExtensionCompressCertificate:    "CompressCertificateExtension",
	uExtensionALPS:                   "ApplicationSettingsExtension",
	uExtensionALPSOld:                "ApplicationSettingsExtension",
	extensionEncryptedClientHello:    "GREASEECHExtension",
	extensionQUICTransportParameters: "QUICTransportParametersExtension",
	extensionEarlyData:               "EarlyDataExtension",
	uExtensionRecordSizeLimit:        "RecordSizeLimitExtension",
	uExtensionDelegatedCredentials:   "DelegatedCredentialsExtension",
}
