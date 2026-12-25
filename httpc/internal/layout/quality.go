package layout

import (
	"math"
	"strconv"
	"strings"
)

const _tokenSymbols = "!#$%&'*+-.^_`|~"

// quality is one item of a list such as Accept-Encoding, as .NET's
// StringWithQualityHeaderValue: a token and an optional q-value.
type quality struct {
	token string
	q     float64
	hasQ  bool
}

// String writes the item as .NET does: "gzip", or "gzip; q=0.5" with one to three decimals,
// a half rounded away from zero.
func (v quality) String() string {
	if !v.hasQ {
		return v.token
	}
	// .NET rounds the value's first 15 digits, so 0.1235, a float just below it, gives 0.124;
	// so does rounding the product.
	s := strconv.FormatFloat(math.Round(v.q*1000)/1000, 'f', 3, 64)
	s = strings.TrimSuffix(strings.TrimSuffix(s, "0"), "0")
	return v.token + "; q=" + s
}

// parseQualities reads a list as .NET parses a raw header value: empty items are skipped,
// and one item it cannot read, or a list with none, leaves the whole value unparsed.
func parseQualities(s string) ([]quality, bool) {
	var items []quality
	for item := range strings.SplitSeq(s, ",") {
		item = strings.Trim(item, " \t")
		if item == "" {
			continue
		}
		v, ok := parseQuality(item)
		if !ok {
			return nil, false
		}
		items = append(items, v)
	}
	return items, len(items) > 0
}

func parseQuality(item string) (quality, bool) {
	tok, param, hasQ := strings.Cut(item, ";")
	v := quality{token: strings.TrimRight(tok, " \t"), hasQ: hasQ}
	if !isToken(v.token) {
		return quality{}, false
	}
	if !hasQ {
		return v, true
	}
	name, value, ok := strings.Cut(param, "=")
	value = strings.Trim(value, " \t")
	if !ok || !strings.EqualFold(strings.Trim(name, " \t"), "q") || !isDecimal(value) {
		return quality{}, false
	}
	q, err := strconv.ParseFloat(value, 64)
	v.q = q
	return v, err == nil && q <= 1
}

// isDecimal reports whether s is digits with at most one dot, which does not come first.
func isDecimal(s string) bool {
	if s == "" || s[0] == '.' || strings.Count(s, ".") > 1 {
		return false
	}
	return strings.Trim(s, "0123456789.") == ""
}

func isToken(s string) bool {
	for _, c := range []byte(s) {
		if !isTokenByte(c) {
			return false
		}
	}
	return s != ""
}

func isTokenByte(c byte) bool {
	return isLetter(c) || '0' <= c && c <= '9' || strings.IndexByte(_tokenSymbols, c) >= 0
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
