package tls

import (
	"bytes"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

var errMalformedHello = errors.New("tls: malformed ClientHello")

// ParseClientHello returns a spec that renders raw's shape: GREASE values
// become GREASE, extensions Go negotiates with get their wired types and the
// rest keep their bytes. raw is one or more TLS records or a bare handshake
// message. Values drawn per connection (random, key shares, ECH payload,
// session ID) are not kept.
func ParseClientHello(raw []byte) (*ClientHelloSpec, error) {
	msg, err := uHelloMessage(raw)
	if err != nil {
		return nil, err
	}
	s := cryptobyte.String(msg)
	var typ uint8
	var body, suites, comp, sid cryptobyte.String
	var vers uint16
	if !s.ReadUint8(&typ) || typ != typeClientHello || !s.ReadUint24LengthPrefixed(&body) || !s.Empty() ||
		!body.ReadUint16(&vers) || !body.Skip(32) || !body.ReadUint8LengthPrefixed(&sid) ||
		!body.ReadUint16LengthPrefixed(&suites) || !body.ReadUint8LengthPrefixed(&comp) {
		return nil, errMalformedHello
	}
	spec := &ClientHelloSpec{CompressionMethods: bytes.Clone(comp)}
	padding := -1
	var padExt *PaddingExtension
	if spec.CipherSuites, err = uParseList[uint16](suites, 0); err != nil {
		return nil, err
	}
	if !body.Empty() {
		var exts cryptobyte.String
		if !body.ReadUint16LengthPrefixed(&exts) || !body.Empty() {
			return nil, errMalformedHello
		}
		greases := 0
		for !exts.Empty() {
			var id uint16
			var data cryptobyte.String
			if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&data) {
				return nil, errMalformedHello
			}
			e, err := uParseExtension(id, data, &greases)
			if err != nil {
				return nil, err
			}
			if id == uExtensionPadding {
				padding = len(data)
				padExt, _ = e.(*PaddingExtension)
			}
			spec.Extensions = append(spec.Extensions, e)
		}
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if padding >= 0 {
		if want, ok := uPaddingLen(len(msg) - 4 - padding); !ok || want != padding {
			if padding == 0 {
				return nil, errors.New("tls: ClientHello has an empty padding extension, which a spec cannot send")
			}
			padExt.Length = padding
		}
	}
	if err := uReproducible(spec, vers, len(sid)); err != nil {
		return nil, err
	}
	return spec, nil
}

// uReproducible reports hello fields a spec has no say in that differ from
// what rendering the spec would send.
func uReproducible(spec *ClientHelloSpec, vers uint16, sidLen int) error {
	_, maxVers := spec.versions()
	if want := min(maxVers, VersionTLS12); vers != want {
		return fmt.Errorf("tls: ClientHello legacy version %#04x, a spec sends %#04x", vers, want)
	}
	wantSID := 32
	if slices.ContainsFunc(spec.Extensions, func(e Extension) bool { _, ok := e.(*QUICTransportParametersExtension); return ok }) {
		wantSID = 0
	}
	if sidLen == 0 && wantSID == 32 {
		spec.NoSessionID = true
		return nil
	}
	if sidLen != wantSID {
		return fmt.Errorf("tls: ClientHello session ID is %d bytes, a spec sends %d", sidLen, wantSID)
	}
	return nil
}

func uHelloMessage(raw []byte) ([]byte, error) {
	if len(raw) > 0 && raw[0] != byte(recordTypeHandshake) {
		return raw, nil
	}
	var msg []byte
	s := cryptobyte.String(raw)
	for !s.Empty() {
		var typ uint8
		var frag cryptobyte.String
		if !s.ReadUint8(&typ) || typ != byte(recordTypeHandshake) || !s.Skip(2) || !s.ReadUint16LengthPrefixed(&frag) {
			return nil, errMalformedHello
		}
		msg = append(msg, frag...)
	}
	return msg, nil
}

// uParseList reads big-endian uint16s, after a length prefix of lenBytes
// (0 for none), with GREASE values set to GREASE.
func uParseList[T ~uint16](s cryptobyte.String, lenBytes int) ([]T, error) {
	var l cryptobyte.String
	switch lenBytes {
	case 0:
		l = s
	case 1:
		if !s.ReadUint8LengthPrefixed(&l) || !s.Empty() {
			return nil, errMalformedHello
		}
	case 2:
		if !s.ReadUint16LengthPrefixed(&l) || !s.Empty() {
			return nil, errMalformedHello
		}
	}
	if len(l)%2 != 0 {
		return nil, errMalformedHello
	}
	var out []T
	for !l.Empty() {
		var v uint16
		l.ReadUint16(&v)
		if isGREASEValue(v) {
			v = GREASE
		}
		out = append(out, T(v))
	}
	return out, nil
}

func uParseStrings(s cryptobyte.String) ([]string, error) {
	var l cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&l) || !s.Empty() {
		return nil, errMalformedHello
	}
	var out []string
	for !l.Empty() {
		var p cryptobyte.String
		if !l.ReadUint8LengthPrefixed(&p) || len(p) == 0 {
			return nil, errMalformedHello
		}
		out = append(out, string(p))
	}
	return out, nil
}

func uParseExtension(id uint16, data cryptobyte.String, greases *int) (Extension, error) {
	foreign := fmt.Errorf("tls: ClientHello extension %d has a body a spec cannot reproduce", id)
	if isGREASEValue(id) {
		*greases++
		if (*greases == 1 && len(data) == 0) || (*greases == 2 && bytes.Equal(data, []byte{0})) {
			return &GREASEExtension{}, nil
		}
		return nil, foreign
	}
	fixed := map[uint16][]byte{
		extensionStatusRequest:        {1, 0, 0, 0, 0},
		extensionSCT:                  {},
		uExtensionEncryptThenMAC:      {},
		extensionExtendedMasterSecret: {},
		uExtensionPostHandshakeAuth:   {},
		extensionEarlyData:            {},
	}
	if want, ok := fixed[id]; ok && !bytes.Equal(data, want) {
		return nil, foreign
	}
	var err error
	var e Extension
	switch id {
	case extensionServerName:
		var names cryptobyte.String
		if len(data) > 0 && (!data.ReadUint16LengthPrefixed(&names) || !data.Empty()) {
			return nil, errMalformedHello
		}
		e = &SNIExtension{}
	case extensionStatusRequest:
		e = &StatusRequestExtension{}
	case extensionSCT:
		e = &SCTExtension{}
	case uExtensionEncryptThenMAC:
		e = &EncryptThenMACExtension{}
	case uExtensionRecordSizeLimit:
		x := &RecordSizeLimitExtension{}
		if !data.ReadUint16(&x.Limit) || !data.Empty() {
			return nil, errMalformedHello
		}
		e = x
	case extensionExtendedMasterSecret:
		e = &ExtendedMasterSecretExtension{}
	case uExtensionPostHandshakeAuth:
		e = &PostHandshakeAuthExtension{}
	case extensionEarlyData:
		e = &EarlyDataExtension{}
	case extensionSupportedCurves:
		x := &SupportedCurvesExtension{}
		x.Curves, err = uParseList[stdtls.CurveID](data, 2)
		e = x
	case extensionSupportedPoints:
		var f cryptobyte.String
		if !data.ReadUint8LengthPrefixed(&f) || !data.Empty() {
			return nil, errMalformedHello
		}
		e = &SupportedPointsExtension{Formats: bytes.Clone(f)}
	case extensionSignatureAlgorithms:
		x := &SignatureAlgorithmsExtension{}
		x.Schemes, err = uParseList[stdtls.SignatureScheme](data, 2)
		e = x
	case extensionSignatureAlgorithmsCert:
		x := &SignatureAlgorithmsCertExtension{}
		x.Schemes, err = uParseList[stdtls.SignatureScheme](data, 2)
		e = x
	case uExtensionDelegatedCredentials:
		x := &DelegatedCredentialsExtension{}
		x.Schemes, err = uParseList[stdtls.SignatureScheme](data, 2)
		e = x
	case extensionALPN:
		x := &ALPNExtension{}
		x.Protocols, err = uParseStrings(data)
		e = x
	case uExtensionALPS, uExtensionALPSOld:
		x := &ApplicationSettingsExtension{}
		if id == uExtensionALPSOld {
			x.CodePoint = id
		}
		x.Protocols, err = uParseStrings(data)
		e = x
	case uExtensionPadding:
		if slices.ContainsFunc(data, func(b byte) bool { return b != 0 }) {
			return nil, foreign
		}
		e = &PaddingExtension{}
	case uExtensionCompressCertificate:
		var algs []uint16
		algs, err = uParseList[uint16](data, 1)
		x := &CompressCertificateExtension{}
		for _, a := range algs {
			x.Algorithms = append(x.Algorithms, CertCompressionAlgo(a))
		}
		e = x
	case extensionSessionTicket:
		e = &SessionTicketExtension{}
	case extensionPreSharedKey:
		var ids, binders cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&ids) || !data.ReadUint16LengthPrefixed(&binders) || !data.Empty() {
			return nil, errMalformedHello
		}
		e = &PreSharedKeyExtension{}
	case extensionSupportedVersions:
		x := &SupportedVersionsExtension{}
		x.Versions, err = uParseList[uint16](data, 1)
		e = x
	case extensionCookie:
		var c cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&c) || !data.Empty() {
			return nil, errMalformedHello
		}
		e = &CookieExtension{}
	case extensionPSKModes:
		var m cryptobyte.String
		if !data.ReadUint8LengthPrefixed(&m) || !data.Empty() {
			return nil, errMalformedHello
		}
		e = &PSKKeyExchangeModesExtension{Modes: bytes.Clone(m)}
	case extensionKeyShare:
		var shares cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&shares) || !data.Empty() {
			return nil, errMalformedHello
		}
		x := &KeyShareExtension{}
		var hybrid, classical []byte
		for !shares.Empty() {
			var g uint16
			var key cryptobyte.String
			if !shares.ReadUint16(&g) || !shares.ReadUint16LengthPrefixed(&key) {
				return nil, errMalformedHello
			}
			if isGREASEValue(g) {
				g = GREASE
			}
			switch CurveID(g) {
			case X25519MLKEM768:
				hybrid = key
			case X25519:
				classical = key
			}
			x.Groups = append(x.Groups, stdtls.CurveID(g))
		}
		x.ReuseX25519 = len(hybrid) > 32 && len(classical) == 32 && bytes.Equal(hybrid[len(hybrid)-32:], classical)
		e = x
	case extensionQUICTransportParameters:
		e = &QUICTransportParametersExtension{}
	case extensionRenegotiationInfo:
		var r cryptobyte.String
		if !data.ReadUint8LengthPrefixed(&r) || !data.Empty() {
			return nil, errMalformedHello
		}
		e = &RenegotiationInfoExtension{}
	case extensionEncryptedClientHello:
		var typ, configID uint8
		var kdf, aead uint16
		var enc, payload cryptobyte.String
		if !data.ReadUint8(&typ) || typ != 0 || !data.ReadUint16(&kdf) || !data.ReadUint16(&aead) ||
			!data.ReadUint8(&configID) || !data.ReadUint16LengthPrefixed(&enc) || len(enc) != 32 ||
			!data.ReadUint16LengthPrefixed(&payload) || len(payload) < 16 || !data.Empty() {
			return nil, foreign
		}
		x := &GREASEECHExtension{
			CipherSuites:   []HPKESymmetricCipherSuite{{KDF: kdf, AEAD: aead}},
			PayloadLengths: []uint16{uint16(len(payload) - 16)},
		}
		if err := x.validate(); err != nil {
			return nil, err
		}
		e = x
	default:
		e = &GenericExtension{ID: id, Data: bytes.Clone(data)}
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

// IsGREASEValue reports whether v is one of the GREASE values of RFC 8701.
func IsGREASEValue(v uint16) bool { return isGREASEValue(v) }

// HelloMessage returns the handshake message in raw, one or more handshake
// records or a bare message.
func HelloMessage(raw []byte) ([]byte, error) { return uHelloMessage(raw) }
