package wiredin

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

var errFingerprintHello = errors.New("wiredin: malformed ClientHello")

type wireExt struct {
	id   uint16
	body cryptobyte.String
}

type wireHello struct {
	version uint16
	suites  []uint16
	exts    []wireExt
}

func (h *wireHello) ext(id uint16) (cryptobyte.String, bool) {
	for _, e := range h.exts {
		if e.id == id {
			return e.body, true
		}
	}
	return nil, false
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// parseWireHello reads raw, one or more handshake records or a bare
// ClientHello message, keeping values as they are on the wire.
func parseWireHello(raw []byte) (*wireHello, error) {
	msg := raw
	if len(raw) > 0 && raw[0] == 0x16 {
		msg = nil
		s := cryptobyte.String(raw)
		for !s.Empty() {
			var typ uint8
			var frag cryptobyte.String
			if !s.ReadUint8(&typ) || typ != 0x16 || !s.Skip(2) || !s.ReadUint16LengthPrefixed(&frag) {
				return nil, errFingerprintHello
			}
			msg = append(msg, frag...)
		}
	}
	s := cryptobyte.String(msg)
	var typ uint8
	var body, sid, suites, comp cryptobyte.String
	h := &wireHello{}
	if !s.ReadUint8(&typ) || typ != 1 || !s.ReadUint24LengthPrefixed(&body) || !s.Empty() ||
		!body.ReadUint16(&h.version) || !body.Skip(32) || !body.ReadUint8LengthPrefixed(&sid) ||
		!body.ReadUint16LengthPrefixed(&suites) || len(suites)%2 != 0 || !body.ReadUint8LengthPrefixed(&comp) {
		return nil, errFingerprintHello
	}
	h.suites = u16List(suites)
	if !body.Empty() {
		var exts cryptobyte.String
		if !body.ReadUint16LengthPrefixed(&exts) || !body.Empty() {
			return nil, errFingerprintHello
		}
		for !exts.Empty() {
			var e wireExt
			if !exts.ReadUint16(&e.id) || !exts.ReadUint16LengthPrefixed(&e.body) {
				return nil, errFingerprintHello
			}
			h.exts = append(h.exts, e)
		}
	}
	return h, nil
}

// u16List returns s's big-endian uint16s without GREASE values.
func u16List(s cryptobyte.String) []uint16 {
	var out []uint16
	var v uint16
	for s.ReadUint16(&v) {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func prefixedU16s(s cryptobyte.String, lenBytes int) []uint16 {
	var l cryptobyte.String
	if lenBytes == 1 && !s.ReadUint8LengthPrefixed(&l) || lenBytes == 2 && !s.ReadUint16LengthPrefixed(&l) {
		return nil
	}
	return u16List(l)
}

func joinValues(vs []uint16, f func(uint16) string, sep string) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = f(v)
	}
	return strings.Join(parts, sep)
}

func decimal(v uint16) string { return strconv.Itoa(int(v)) }

// JA3 returns raw's JA3 string, with GREASE values left out. raw is one or
// more handshake records or a bare ClientHello message.
func JA3(raw []byte) (string, error) {
	h, err := parseWireHello(raw)
	if err != nil {
		return "", err
	}
	var ids []uint16
	for _, e := range h.exts {
		if !isGREASE(e.id) {
			ids = append(ids, e.id)
		}
	}
	var groups []uint16
	if b, ok := h.ext(10); ok {
		groups = prefixedU16s(b, 2)
	}
	var points []string
	if b, ok := h.ext(11); ok {
		var f cryptobyte.String
		if b.ReadUint8LengthPrefixed(&f) {
			for _, p := range f {
				points = append(points, strconv.Itoa(int(p)))
			}
		}
	}
	return strings.Join([]string{
		decimal(h.version),
		joinValues(h.suites, decimal, "-"),
		joinValues(ids, decimal, "-"),
		joinValues(groups, decimal, "-"),
		strings.Join(points, "-"),
	}, ","), nil
}

// JA3Hash returns the MD5 of raw's JA3 string, in hex.
func JA3Hash(raw []byte) (string, error) {
	s, err := JA3(raw)
	if err != nil {
		return "", err
	}
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:]), nil
}

// JA4 returns raw's JA4 fingerprint, as FoxIO specifies it. raw is one or
// more handshake records or a bare ClientHello message; a hello carrying
// quic_transport_parameters is fingerprinted as QUIC.
func JA4(raw []byte) (string, error) {
	h, err := parseWireHello(raw)
	if err != nil {
		return "", err
	}
	proto := "t"
	if _, ok := h.ext(57); ok {
		proto = "q"
	}
	version := h.version
	if b, ok := h.ext(43); ok {
		if vs := prefixedU16s(b, 1); len(vs) > 0 {
			version = slices.Max(vs)
		}
	}
	sni := "i"
	if _, ok := h.ext(0); ok {
		sni = "d"
	}
	var ids []uint16
	for _, e := range h.exts {
		if !isGREASE(e.id) {
			ids = append(ids, e.id)
		}
	}
	var hashed []uint16
	for _, id := range ids {
		if id != 0 && id != 16 {
			hashed = append(hashed, id)
		}
	}
	slices.Sort(hashed)
	extStr := joinValues(hashed, hex4, ",")
	if b, ok := h.ext(13); ok {
		if sigs := prefixedU16s(b, 2); len(sigs) > 0 {
			extStr += "_" + joinValues(sigs, hex4, ",")
		}
	}
	suites := slices.Sorted(slices.Values(h.suites))
	a := fmt.Sprintf("%s%s%s%02d%02d%s", proto, ja4Version(version), sni, min(len(h.suites), 99), min(len(ids), 99), ja4ALPN(h))
	return a + "_" + ja4Hash(len(suites), joinValues(suites, hex4, ",")) + "_" + ja4Hash(len(hashed), extStr), nil
}

func hex4(v uint16) string { return fmt.Sprintf("%04x", v) }

func ja4Hash(n int, s string) string {
	if n == 0 {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func ja4ALPN(h *wireHello) string {
	b, ok := h.ext(16)
	var list, first cryptobyte.String
	if !ok || !b.ReadUint16LengthPrefixed(&list) || !list.ReadUint8LengthPrefixed(&first) || len(first) == 0 {
		return "00"
	}
	alnum := func(c byte) bool { return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' }
	f, l := first[0], first[len(first)-1]
	if alnum(f) && alnum(l) {
		return string([]byte{f, l})
	}
	x := hex.EncodeToString(first)
	return string([]byte{x[0], x[len(x)-1]})
}
