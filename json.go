package wiredin

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/0xConstant1/wiredin/dicttls"
)

// The JSON format's version; MarshalSpecJSON writes it and UnmarshalSpecJSON
// reads nothing newer.
const jsonVersion = 1

type specJSON struct {
	Version            int               `json:"version"`
	CipherSuites       []string          `json:"cipher_suites"`
	CompressionMethods *[]int            `json:"compression_methods,omitempty"`
	Extensions         []json.RawMessage `json:"extensions"`
	NoSessionID        bool              `json:"no_session_id,omitempty"`
	ShuffleExtensions  bool              `json:"shuffle_extensions,omitempty"`
}

type extJSON struct {
	Name           string            `json:"name"`
	Data           *string           `json:"data,omitempty"`
	Groups         []string          `json:"groups,omitempty"`
	Formats        []int             `json:"formats,omitempty"`
	Schemes        []string          `json:"schemes,omitempty"`
	Protocols      []string          `json:"protocols,omitempty"`
	Settings       map[string]string `json:"settings,omitempty"`
	Versions       []string          `json:"versions,omitempty"`
	Modes          []int             `json:"modes,omitempty"`
	Algorithms     []string          `json:"algorithms,omitempty"`
	HPKESuites     []hpkeJSON        `json:"hpke_suites,omitempty"`
	PayloadLengths []uint16          `json:"payload_lengths,omitempty"`
	CodePoint      uint16            `json:"code_point,omitempty"`
	Limit          uint16            `json:"limit,omitempty"`
	Length         int               `json:"length,omitempty"`
	ReuseX25519    bool              `json:"reuse_x25519,omitempty"`
}

type hpkeJSON struct {
	KDF  uint16 `json:"kdf"`
	AEAD uint16 `json:"aead"`
}

type nameTable struct {
	byValue map[uint16]string
	byName  map[string]uint16
}

var (
	suiteNames   = nameTable{dicttls.DictCipherSuiteValueIndexed, dicttls.DictCipherSuiteNameIndexed}
	groupNames   = nameTable{dicttls.DictSupportedGroupsValueIndexed, dicttls.DictSupportedGroupsNameIndexed}
	schemeNames  = nameTable{dicttls.DictSignatureSchemeValueIndexed, dicttls.DictSignatureSchemeNameIndexed}
	certAlgNames = nameTable{dicttls.DictCertificateCompressionAlgorithmValueIndexed, dicttls.DictCertificateCompressionAlgorithmNameIndexed}
	extNames     = nameTable{
		map[uint16]string{0xfe0d: "encrypted_client_hello"},
		map[string]uint16{"encrypted_client_hello": 0xfe0d},
	}
	versionNames = nameTable{
		map[uint16]string{0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"},
		map[string]uint16{"TLS 1.0": 0x0301, "TLS 1.1": 0x0302, "TLS 1.2": 0x0303, "TLS 1.3": 0x0304},
	}
)

func (t nameTable) name(v uint16) string {
	if v == GREASE {
		return "GREASE"
	}
	if n, ok := t.byValue[v]; ok && t.byName[n] == v {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}

func (t nameTable) value(name, what string) (uint16, error) {
	if name == "GREASE" {
		return GREASE, nil
	}
	if v, ok := t.byName[name]; ok {
		return v, nil
	}
	if h, ok := strings.CutPrefix(name, "0x"); ok && len(h) == 4 {
		if v, err := strconv.ParseUint(h, 16, 16); err == nil {
			return uint16(v), nil
		}
	}
	return 0, fmt.Errorf("wiredin: unknown %s %q", what, name)
}

func extName(id uint16) string {
	if n, ok := extNames.byValue[id]; ok {
		return n
	}
	return nameTable{dicttls.DictExtTypeValueIndexed, dicttls.DictExtTypeNameIndexed}.name(id)
}

func extID(name string) (uint16, error) {
	if v, ok := extNames.byName[name]; ok {
		return v, nil
	}
	return nameTable{dicttls.DictExtTypeValueIndexed, dicttls.DictExtTypeNameIndexed}.value(name, "extension")
}

func names[T ~uint16](t nameTable, in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = t.name(uint16(v))
	}
	return out
}

func values[T ~uint16](t nameTable, in []string, what string) ([]T, error) {
	var out []T
	for _, n := range in {
		v, err := t.value(n, what)
		if err != nil {
			return nil, err
		}
		out = append(out, T(v))
	}
	return out, nil
}

func ints(in []uint8) []int {
	if in == nil {
		return nil
	}
	out := make([]int, len(in))
	for i, v := range in {
		out[i] = int(v)
	}
	return out
}

func bytesOf(in []int) ([]uint8, error) {
	if in == nil {
		return nil, nil
	}
	out := make([]uint8, len(in))
	for i, v := range in {
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("wiredin: %d is not a byte", v)
		}
		out[i] = uint8(v)
	}
	return out, nil
}

// MarshalSpecJSON writes s in the versioned JSON format, naming values as
// IANA does and writing "0x…" for unnamed ones.
func MarshalSpecJSON(s *ClientHelloSpec) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("wiredin: nil spec")
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	out := specJSON{Version: jsonVersion, CipherSuites: names(suiteNames, s.CipherSuites), NoSessionID: s.NoSessionID, ShuffleExtensions: s.ShuffleExtensions}
	if s.CompressionMethods != nil {
		m := ints(s.CompressionMethods)
		out.CompressionMethods = &m
	}
	out.Extensions = []json.RawMessage{}
	for _, e := range s.Extensions {
		x, err := extToJSON(e)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		out.Extensions = append(out.Extensions, b)
	}
	return json.Marshal(out)
}

func extToJSON(e Extension) (extJSON, error) {
	x := extJSON{Name: extName(e.ExtensionID())}
	switch e := e.(type) {
	case *GREASEExtension:
		x.Name = "GREASE"
	case *SupportedCurvesExtension:
		x.Groups = names(groupNames, e.Curves)
	case *KeyShareExtension:
		x.Groups = names(groupNames, e.Groups)
		x.ReuseX25519 = e.ReuseX25519
	case *SupportedPointsExtension:
		x.Formats = ints(e.Formats)
	case *SignatureAlgorithmsExtension:
		x.Schemes = names(schemeNames, e.Schemes)
	case *SignatureAlgorithmsCertExtension:
		x.Schemes = names(schemeNames, e.Schemes)
	case *DelegatedCredentialsExtension:
		x.Schemes = names(schemeNames, e.Schemes)
	case *ALPNExtension:
		x.Protocols = e.Protocols
	case *ApplicationSettingsExtension:
		x.Protocols = e.Protocols
		x.CodePoint = e.CodePoint
		if e.Settings != nil {
			x.Settings = map[string]string{}
			for p, v := range e.Settings {
				x.Settings[p] = hex.EncodeToString(v)
			}
		}
	case *SupportedVersionsExtension:
		x.Versions = names(versionNames, e.Versions)
	case *PSKKeyExchangeModesExtension:
		x.Modes = ints(e.Modes)
	case *CompressCertificateExtension:
		x.Algorithms = names(certAlgNames, e.Algorithms)
	case *RecordSizeLimitExtension:
		x.Limit = e.Limit
	case *PaddingExtension:
		x.Length = e.Length
	case *GREASEECHExtension:
		for _, s := range e.CipherSuites {
			x.HPKESuites = append(x.HPKESuites, hpkeJSON{s.KDF, s.AEAD})
		}
		x.PayloadLengths = e.PayloadLengths
	case *GenericExtension:
		if e.Data != nil {
			d := hex.EncodeToString(e.Data)
			x.Data = &d
		}
	case FixedExtension:
		if _, wired := typedExtension(e.ExtensionID()); !wired {
			d := hex.EncodeToString(e.ExtensionBody())
			x.Data = &d
		}
	}
	for _, p := range x.Protocols {
		if !utf8.ValidString(p) {
			return x, fmt.Errorf("wiredin: protocol %q is not valid UTF-8", p)
		}
	}
	for p := range x.Settings {
		if !utf8.ValidString(p) {
			return x, fmt.Errorf("wiredin: protocol %q is not valid UTF-8", p)
		}
	}
	return x, nil
}

// typedExtension returns a new extension of the type that carries id, if
// the handshake negotiates with id.
func typedExtension(id uint16) (Extension, bool) {
	switch id {
	case 0:
		return &SNIExtension{}, true
	case 5:
		return &StatusRequestExtension{}, true
	case 10:
		return &SupportedCurvesExtension{}, true
	case 11:
		return &SupportedPointsExtension{}, true
	case 13:
		return &SignatureAlgorithmsExtension{}, true
	case 16:
		return &ALPNExtension{}, true
	case 18:
		return &SCTExtension{}, true
	case 21:
		return &PaddingExtension{}, true
	case 22:
		return &EncryptThenMACExtension{}, true
	case 23:
		return &ExtendedMasterSecretExtension{}, true
	case 27:
		return &CompressCertificateExtension{}, true
	case 28:
		return &RecordSizeLimitExtension{}, true
	case 34:
		return &DelegatedCredentialsExtension{}, true
	case 35:
		return &SessionTicketExtension{}, true
	case 41:
		return &PreSharedKeyExtension{}, true
	case 42:
		return &EarlyDataExtension{}, true
	case 43:
		return &SupportedVersionsExtension{}, true
	case 44:
		return &CookieExtension{}, true
	case 45:
		return &PSKKeyExchangeModesExtension{}, true
	case 49:
		return &PostHandshakeAuthExtension{}, true
	case 50:
		return &SignatureAlgorithmsCertExtension{}, true
	case 51:
		return &KeyShareExtension{}, true
	case 57:
		return &QUICTransportParametersExtension{}, true
	case 0xff01:
		return &RenegotiationInfoExtension{}, true
	case 0xfe0d:
		return &GREASEECHExtension{}, true
	case 17513:
		return &ApplicationSettingsExtension{CodePoint: 17513}, true
	case 17613:
		return &ApplicationSettingsExtension{}, true
	}
	return nil, false
}

// UnmarshalSpecJSON reads a spec written by MarshalSpecJSON or by hand and
// validates it.
func UnmarshalSpecJSON(b []byte) (*ClientHelloSpec, error) {
	_, s, err := decodeSpecJSON(b)
	return s, err
}

// specTemplate is decoded and validated spec JSON, from which spec builds a
// fresh spec on each call.
type specTemplate struct {
	in   specJSON
	exts []extJSON
}

// decodeSpecJSON returns b's template and the validated spec it builds.
func decodeSpecJSON(b []byte) (specTemplate, *ClientHelloSpec, error) {
	var in specJSON
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return specTemplate{}, nil, fmt.Errorf("wiredin: spec JSON: %w", err)
	}
	if d.More() {
		return specTemplate{}, nil, fmt.Errorf("wiredin: spec JSON has data after the object")
	}
	if in.Version != jsonVersion {
		return specTemplate{}, nil, fmt.Errorf("wiredin: spec JSON version %d, want %d", in.Version, jsonVersion)
	}
	t := specTemplate{in: in, exts: make([]extJSON, len(in.Extensions))}
	for i, raw := range in.Extensions {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return specTemplate{}, nil, fmt.Errorf("wiredin: spec JSON extension: %w", err)
		}
		if err := json.Unmarshal(raw, &t.exts[i]); err != nil {
			return specTemplate{}, nil, fmt.Errorf("wiredin: spec JSON extension: %w", err)
		}
		if _, err := t.exts[i].extension(fields); err != nil {
			return specTemplate{}, nil, err
		}
	}
	s, err := t.spec()
	if err == nil {
		err = s.Validate()
	}
	if err != nil {
		return specTemplate{}, nil, err
	}
	return t, s, nil
}

func (t specTemplate) spec() (*ClientHelloSpec, error) {
	in := t.in
	s := &ClientHelloSpec{NoSessionID: in.NoSessionID, ShuffleExtensions: in.ShuffleExtensions}
	var err error
	if s.CipherSuites, err = values[uint16](suiteNames, in.CipherSuites, "cipher suite"); err != nil {
		return nil, err
	}
	if in.CompressionMethods != nil {
		if s.CompressionMethods, err = bytesOf(*in.CompressionMethods); err != nil {
			return nil, err
		}
		if s.CompressionMethods == nil {
			s.CompressionMethods = []uint8{}
		}
	}
	s.Extensions = make([]Extension, len(t.exts))
	for i, x := range t.exts {
		if s.Extensions[i], err = x.extension(nil); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// extension builds a fresh extension from x, and fails if fields holds a key
// that its type does not use.
func (x extJSON) extension(fields map[string]json.RawMessage) (Extension, error) {
	used := map[string]bool{"name": true}
	use := func(keys ...string) {
		for _, k := range keys {
			used[k] = true
		}
	}
	var e Extension
	if x.Name == "GREASE" {
		e = &GREASEExtension{}
	} else {
		id, err := extID(x.Name)
		if err != nil {
			return nil, err
		}
		typed, ok := typedExtension(id)
		if !ok {
			g := &GenericExtension{ID: id}
			if x.Data != nil {
				if g.Data, err = hex.DecodeString(*x.Data); err != nil {
					return nil, fmt.Errorf("wiredin: extension %s data: %w", x.Name, err)
				}
			}
			use("data")
			e = g
		} else if e, err = fillExtension(typed, x, use); err != nil {
			return nil, err
		}
	}
	for k := range fields {
		if !used[k] {
			return nil, fmt.Errorf("wiredin: extension %s has no field %q", x.Name, k)
		}
	}
	return e, nil
}

func fillExtension(e Extension, x extJSON, use func(...string)) (Extension, error) {
	var err error
	switch e := e.(type) {
	case *SupportedCurvesExtension:
		use("groups")
		e.Curves, err = values[tls.CurveID](groupNames, x.Groups, "group")
	case *KeyShareExtension:
		use("groups", "reuse_x25519")
		e.Groups, err = values[tls.CurveID](groupNames, x.Groups, "group")
		e.ReuseX25519 = x.ReuseX25519
	case *SupportedPointsExtension:
		use("formats")
		e.Formats, err = bytesOf(x.Formats)
	case *SignatureAlgorithmsExtension:
		use("schemes")
		e.Schemes, err = values[tls.SignatureScheme](schemeNames, x.Schemes, "signature scheme")
	case *SignatureAlgorithmsCertExtension:
		use("schemes")
		e.Schemes, err = values[tls.SignatureScheme](schemeNames, x.Schemes, "signature scheme")
	case *DelegatedCredentialsExtension:
		use("schemes")
		e.Schemes, err = values[tls.SignatureScheme](schemeNames, x.Schemes, "signature scheme")
	case *ALPNExtension:
		use("protocols")
		e.Protocols = slices.Clone(x.Protocols)
	case *ApplicationSettingsExtension:
		use("protocols", "settings", "code_point")
		if x.CodePoint != 0 {
			e.CodePoint = x.CodePoint
		}
		e.Protocols = slices.Clone(x.Protocols)
		if x.Settings != nil {
			e.Settings = map[string][]byte{}
			for p, v := range x.Settings {
				if e.Settings[p], err = hex.DecodeString(v); err != nil {
					return nil, fmt.Errorf("wiredin: ALPS settings for %s: %w", p, err)
				}
			}
		}
	case *SupportedVersionsExtension:
		use("versions")
		e.Versions, err = values[uint16](versionNames, x.Versions, "version")
	case *PSKKeyExchangeModesExtension:
		use("modes")
		e.Modes, err = bytesOf(x.Modes)
	case *CompressCertificateExtension:
		use("algorithms")
		e.Algorithms, err = values[CertCompressionAlgo](certAlgNames, x.Algorithms, "certificate compression algorithm")
	case *RecordSizeLimitExtension:
		use("limit")
		e.Limit = x.Limit
	case *PaddingExtension:
		use("length")
		e.Length = x.Length
	case *GREASEECHExtension:
		use("hpke_suites", "payload_lengths")
		for _, s := range x.HPKESuites {
			e.CipherSuites = append(e.CipherSuites, HPKESymmetricCipherSuite{KDF: s.KDF, AEAD: s.AEAD})
		}
		e.PayloadLengths = slices.Clone(x.PayloadLengths)
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

// The profile format's version: 2 adds browser versions and named stacks, 3 the HTTP stack.
const profileJSONVersion = 3

type profileJSON struct {
	Version         int             `json:"version"`
	Name            string          `json:"name"`
	BrowserVersions []string        `json:"browser_versions,omitempty"`
	Captured        []string        `json:"captured,omitempty"`
	Spec            json.RawMessage `json:"spec"`
	Stack           json.RawMessage `json:"stack"`
	HTTP            json.RawMessage `json:"http,omitempty"`
}

// MarshalProfileJSON writes p's name, version, stack, HTTP stack and spec. A stack equal
// to a named one (boringssl, nss, conscrypt, openssl3, sunjsse25, go, dotnet,
// dotnet6, urllib, curl) is written as its name, and so is an HTTP stack equal to a
// built-in (dotnet, dotnet6, okhttp4, urllib, http10). The zero HTTPStack is
// left out.
func MarshalProfileJSON(p Profile) ([]byte, error) {
	if p.Spec == nil {
		return nil, fmt.Errorf("wiredin: profile has no Spec")
	}
	spec, err := MarshalSpecJSON(p.Spec())
	if err != nil {
		return nil, err
	}
	stack, err := marshalStack(p.Stack)
	if err != nil {
		return nil, err
	}
	out := profileJSON{Version: profileJSONVersion, Name: p.Name, Spec: spec, Stack: stack}
	if !reflect.DeepEqual(p.HTTP, HTTPStack{}) {
		if out.HTTP, err = marshalHTTP(p.HTTP); err != nil {
			return nil, err
		}
	}
	if p.Version != "" {
		out.BrowserVersions = []string{p.Version}
	}
	return json.Marshal(out)
}

// UnmarshalProfileJSON reads a profile written by MarshalProfileJSON, or by
// an earlier version of it; its Spec returns a fresh copy of the spec on
// every call, and its Version is the newest browser version listed.
func UnmarshalProfileJSON(b []byte) (Profile, error) {
	f, err := unmarshalProfileFile(b)
	if err != nil {
		return Profile{}, err
	}
	return f.profile(""), nil
}

// profileFile is a decoded profile document with every version it lists.
type profileFile struct {
	name     string
	versions []string
	captured []string
	spec     specTemplate
	stack    Stack
	stackRef string
	http     HTTPStack
	httpRef  string
}

func unmarshalProfileFile(b []byte) (profileFile, error) {
	var in profileJSON
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return profileFile{}, fmt.Errorf("wiredin: profile JSON: %w", err)
	}
	if d.More() {
		return profileFile{}, fmt.Errorf("wiredin: profile JSON has data after the object")
	}
	if in.Version < 1 || in.Version > profileJSONVersion {
		return profileFile{}, fmt.Errorf("wiredin: profile JSON version %d, want %d", in.Version, profileJSONVersion)
	}
	spec, _, err := decodeSpecJSON(in.Spec)
	if err != nil {
		return profileFile{}, err
	}
	f := profileFile{name: in.Name, versions: in.BrowserVersions, captured: in.Captured, spec: spec}
	var name string
	if in.Version > 1 && json.Unmarshal(in.Stack, &name) == nil {
		stack, ok := stackByName(name)
		if !ok {
			return profileFile{}, fmt.Errorf("wiredin: profile JSON: unknown stack %q", name)
		}
		f.stack, f.stackRef = stack, name
	} else if err := json.Unmarshal(in.Stack, &f.stack); err != nil {
		return profileFile{}, fmt.Errorf("wiredin: profile JSON stack: %w", err)
	}
	if in.HTTP != nil {
		if in.Version < 3 {
			return profileFile{}, fmt.Errorf("wiredin: profile JSON version %d has no http", in.Version)
		}
		if f.http, f.httpRef, err = unmarshalHTTP(in.HTTP); err != nil {
			return profileFile{}, err
		}
	}
	for _, v := range f.versions {
		if v == "" || strings.Contains(v, "-") {
			return profileFile{}, fmt.Errorf("wiredin: profile JSON: browser version %q", v)
		}
	}
	return f, nil
}

// profile returns the file's profile as version v, or its newest version.
func (f profileFile) profile(v string) Profile {
	if v == "" {
		v = f.newest()
	}
	spec := f.spec
	return Profile{
		Name:    f.name,
		Version: v,
		Stack:   f.stack,
		HTTP:    f.http.Clone(),
		Spec: func() *ClientHelloSpec {
			s, _ := spec.spec()
			return s
		},
	}
}

func (f profileFile) newest() string {
	var v string
	for _, x := range f.versions {
		if v == "" || compareVersions(x, v) > 0 {
			v = x
		}
	}
	return v
}

// compareVersions orders dotted versions numerically part by part; a part
// that is not a number compares as text.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		x, errx := strconv.Atoi(pa[i])
		y, erry := strconv.Atoi(pb[i])
		if errx != nil || erry != nil {
			if c := strings.Compare(pa[i], pb[i]); c != 0 {
				return c
			}
			continue
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func marshalStack(s Stack) (json.RawMessage, error) {
	if name, ok := stackName(s); ok {
		return json.Marshal(name)
	}
	return json.Marshal(s)
}
