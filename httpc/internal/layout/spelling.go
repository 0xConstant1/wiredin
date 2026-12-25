package layout

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0xConstant1/wiredin"
)

// spelling is how .NET writes one known header.
type spelling struct {
	name string // as .NET writes it, whatever case the app used
	// values reads a header's value into the values .NET keeps, each as it writes them back,
	// and reports false for one .NET refuses. Nil keeps the value as it is.
	values func(string) ([]string, bool)
	sep    string // what joins the header's values, "" for ", "
	single bool   // .NET refuses a second value
}

// _spellings are the headers .NET knows (KnownHeaders.cs), by their lowercase name. The
// framing headers, Host, Content-Length and Transfer-Encoding, are the stack's own to write.
var _spellings = func() map[string]spelling {
	known := []spelling{
		{name: "Accept", values: listOf(mediaType)},
		{name: "Accept-Charset", values: parsedQualities},
		{name: "Accept-Encoding", values: parsedQualities},
		{name: "Accept-Language", values: parsedQualities},
		{name: "Allow", values: listOf(token)},
		{name: "Authorization", values: authorization, single: true},
		{name: "Cache-Control", values: cacheControl},
		{name: "Connection", values: listOf(token)},
		{name: "Content-Disposition", values: one(withParams(token)), single: true},
		{name: "Content-Encoding", values: listOf(token)},
		{name: "Content-Language", values: listOf(token)},
		{name: "Content-Location", values: uri, single: true},
		{name: "Content-MD5", values: base64Bytes, single: true},
		{name: "Content-Range", values: one(contentRange), single: true},
		{name: "Content-Type", values: one(mediaType), single: true},
		{name: "Cookie", sep: "; "},
		{name: "Date", values: date, single: true},
		{name: "Expect", values: listOf(withParams(nameValue))},
		{name: "Expires", values: date, single: true},
		{name: "From", values: trimmed, single: true},
		{name: "If-Match", values: listOf(entityTag)},
		{name: "If-Modified-Since", values: date, single: true},
		{name: "If-None-Match", values: listOf(entityTag)},
		{name: "If-Range", values: tagOrDate, single: true},
		{name: "If-Unmodified-Since", values: date, single: true},
		{name: "Last-Modified", values: date, single: true},
		{name: "Max-Forwards", values: one(number), single: true},
		{name: "Pragma", values: listOf(nameValue)},
		{name: "Proxy-Authorization", values: authorization, single: true},
		{name: "Range", values: one(byteRange), single: true},
		{name: "Referer", values: uri, single: true},
		{name: "TE", values: listOf(withParams(token))},
		{name: "Trailer", values: listOf(token)},
		{name: "Upgrade", values: listOf(product)},
		{name: "User-Agent", values: userAgent, sep: " "},
		{name: "Via", values: listOf(via)},
		{name: "Warning", values: listOf(warning)},
	}
	for _, name := range []string{
		"Accept-Patch", "Alt-Used", "Content-Security-Policy", "Cookie2",
		"Cross-Origin-Resource-Policy", "Expect-CT", "Keep-Alive", "Link", "Origin", "P3P",
		"Proxy-Connection", "Proxy-Support", "Public-Key-Pins", "Referrer-Policy", "Refresh",
		"Sec-WebSocket-Extensions", "Sec-WebSocket-Key", "Sec-WebSocket-Protocol",
		"Sec-WebSocket-Version", "Server-Timing", "Strict-Transport-Security",
		"Timing-Allow-Origin", "TSV", "Upgrade-Insecure-Requests", "X-AspNet-Version", "X-Cache",
		"X-Content-Duration", "X-Content-Type-Options", "X-Frame-Options", "X-MSEdge-Ref",
		"X-Powered-By", "X-Request-ID", "X-Served-By", "X-UA-Compatible", "X-XSS-Protection",
		"grpc-encoding", "grpc-message", "grpc-status",
	} {
		known = append(known, spelling{name: name})
	}
	m := make(map[string]spelling, len(known))
	for _, s := range known {
		m[strings.ToLower(s.name)] = s
	}
	return m
}()

// Spell returns the caller's fields as the client's library writes what its app adds. The
// input stays as it is.
func Spell(how wiredin.HeaderSpelling, caller []field) []field {
	if how == wiredin.SpellingKept || len(caller) == 0 {
		return caller
	}
	out := make([]field, 0, len(caller))
	for _, f := range caller {
		lower := strings.ToLower(f.Name)
		s, known := _spellings[lower]
		switch {
		case lower == "host", lower == "content-length", lower == "transfer-encoding":
			out = append(out, f)
			continue
		case !known:
			s.name = f.Name
		case how == wiredin.SpellingDotNet6 && lower == "timing-allow-origin":
			s.name = f.Name
		case how == wiredin.SpellingDotNet6 && lower == "cookie":
			s.sep = ""
		}
		value := f.Value
		if s.values != nil {
			if vs, ok := s.values(value); ok {
				if len(vs) == 0 {
					continue // .NET adds nothing for an empty list
				}
				value = strings.Join(vs, s.separator())
			}
		}
		at := slices.IndexFunc(out, func(o field) bool { return strings.EqualFold(o.Name, f.Name) })
		switch {
		case at < 0 || s.single:
			out = append(out, field{Name: s.name, Value: value})
		case lower == "cache-control":
			out[at].Value = mergeCacheControl(out[at].Value, value)
		default:
			out[at].Value += s.separator() + value
		}
	}
	return out
}

func (s spelling) separator() string {
	if s.sep == "" {
		return ", "
	}
	return s.sep
}

// mergeCacheControl joins a second Cache-Control to the first, as .NET parses both into the
// one value it keeps.
func mergeCacheControl(a, b string) string {
	joined := a + ", " + b
	if vs, ok := cacheControl(joined); ok {
		return strings.Join(vs, "")
	}
	return joined
}

// scan reads a header value from left to right. Its methods read one element and return ""
// when there is none.
type scan struct {
	s string
	i int
}

func (p *scan) done() bool { return p.i >= len(p.s) }

func (p *scan) space() {
	for !p.done() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *scan) skip(c byte) bool {
	if p.done() || p.s[p.i] != c {
		return false
	}
	p.i++
	return true
}

func (p *scan) while(ok func(byte) bool) string {
	start := p.i
	for !p.done() && ok(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

func (p *scan) token() string  { return p.while(isTokenByte) }
func (p *scan) digits() string { return p.while(func(c byte) bool { return '0' <= c && c <= '9' }) }

// quoted reads a quoted string, quotes and all.
func (p *scan) quoted() string {
	start := p.i
	if !p.skip('"') {
		return ""
	}
	for !p.done() {
		switch p.s[p.i] {
		case '\\':
			p.i++
		case '"':
			p.i++
			return p.s[start:p.i]
		}
		p.i++
	}
	p.i = start
	return ""
}

// comment reads a parenthesized comment, which may hold others.
func (p *scan) comment() string {
	start, depth := p.i, 0
	for !p.done() {
		switch p.s[p.i] {
		case '\\':
			p.i++
		case '(':
			depth++
		case ')':
			depth--
		}
		p.i++
		if depth == 0 {
			if p.i > len(p.s) || p.s[start] != '(' {
				break
			}
			return p.s[start:p.i]
		}
	}
	p.i = start
	return ""
}

// element reads one element of a value and returns it as .NET writes it.
type element func(*scan) (string, bool)

// listOf reads a comma-separated list, whose empty elements .NET skips.
func listOf(read element) func(string) ([]string, bool) {
	return func(s string) ([]string, bool) {
		var out []string
		p := &scan{s: s}
		for {
			for p.space(); p.skip(','); p.space() {
			}
			if p.done() {
				return out, true
			}
			v, ok := read(p)
			p.space()
			if !ok || !p.done() && p.s[p.i] != ',' {
				return nil, false
			}
			out = append(out, v)
		}
	}
}

// one reads a value that is a single element.
func one(read element) func(string) ([]string, bool) {
	return func(s string) ([]string, bool) {
		p := &scan{s: s}
		p.space()
		v, ok := read(p)
		p.space()
		return []string{v}, ok && p.done()
	}
}

func parsedQualities(s string) ([]string, bool) {
	if strings.Trim(s, ", \t") == "" {
		return nil, true
	}
	items, ok := parseQualities(s)
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.String()
	}
	return out, ok
}

func token(p *scan) (string, bool) {
	t := p.token()
	return t, t != ""
}

// nameValue reads name or name=value.
func nameValue(p *scan) (string, bool) {
	name := p.token()
	if name == "" {
		return "", false
	}
	p.space()
	if !p.skip('=') {
		return name, true
	}
	p.space()
	v := p.token()
	if v == "" {
		v = p.quoted()
	}
	return name + "=" + v, v != ""
}

// withParams reads read's element and the ;-separated parameters after it.
func withParams(read element) element {
	return func(p *scan) (string, bool) {
		v, ok := read(p)
		if !ok {
			return "", false
		}
		for p.space(); p.skip(';'); p.space() {
			p.space()
			param, ok := nameValue(p)
			if !ok {
				return "", false
			}
			v += "; " + param
		}
		return v, true
	}
}

var mediaType = withParams(func(p *scan) (string, bool) {
	kind := p.token()
	p.space()
	slash := p.skip('/')
	p.space()
	sub := p.token()
	return kind + "/" + sub, kind != "" && slash && sub != ""
})

func product(p *scan) (string, bool) {
	name := p.token()
	end := p.i
	p.space()
	if !p.skip('/') {
		p.i = end
		return name, name != ""
	}
	p.space()
	version := p.token()
	return name + "/" + version, name != "" && version != ""
}

// userAgent reads products and comments, with space between any two.
func userAgent(s string) ([]string, bool) {
	var out []string
	p := &scan{s: s}
	p.space()
	for !p.done() {
		v := p.comment()
		if v == "" {
			var ok bool
			if v, ok = product(p); !ok {
				return nil, false
			}
		}
		out = append(out, v)
		end := p.i
		p.space()
		if p.i == end && !p.done() {
			return nil, false
		}
	}
	return out, len(out) > 0
}

func entityTag(p *scan) (string, bool) {
	if p.skip('*') {
		return "*", true
	}
	weak := ""
	if p.skip('W') || p.skip('w') {
		if !p.skip('/') {
			return "", false
		}
		weak = "W/"
		p.space()
	}
	tag := p.quoted()
	return weak + tag, tag != ""
}

func authorization(s string) ([]string, bool) {
	p := &scan{s: s}
	p.space()
	scheme := p.token()
	if scheme == "" {
		return nil, false
	}
	rest := strings.TrimRight(p.s[p.i:], " \t")
	switch param := strings.TrimLeft(rest, " \t"); {
	case rest == "":
		return []string{scheme}, true
	case param == rest, strings.Contains(param, ",") && !strings.Contains(param, "="):
		return nil, false
	default:
		return []string{scheme + " " + param}, true
	}
}

// number reads digits, which .NET writes without leading zeros.
func number(p *scan) (string, bool) {
	d := p.digits()
	if d == "" {
		return "", false
	}
	n, err := strconv.ParseInt(d, 10, 64)
	return strconv.FormatInt(n, 10), err == nil
}

func byteRange(p *scan) (string, bool) {
	unit := p.token()
	p.space()
	if unit == "" || !p.skip('=') {
		return "", false
	}
	ranges, ok := listOf(func(p *scan) (string, bool) {
		from, hasFrom := number(p)
		p.space()
		if !p.skip('-') {
			return "", false
		}
		p.space()
		to, hasTo := number(p)
		if hasFrom && hasTo && (len(from) > len(to) || len(from) == len(to) && from > to) {
			return "", false
		}
		return from + "-" + to, hasFrom || hasTo
	})(p.s[p.i:])
	p.i = len(p.s)
	return unit + "=" + strings.Join(ranges, ", "), ok && len(ranges) > 0
}

func contentRange(p *scan) (string, bool) {
	unit := p.token()
	start := p.i
	p.space()
	if unit == "" || p.i == start {
		return "", false
	}
	span := "*"
	if !p.skip('*') {
		from, okFrom := number(p)
		p.space()
		dash := p.skip('-')
		p.space()
		to, okTo := number(p)
		if !okFrom || !dash || !okTo {
			return "", false
		}
		span = from + "-" + to
	}
	p.space()
	if !p.skip('/') {
		return "", false
	}
	p.space()
	if p.skip('*') {
		return unit + " " + span + "/*", true
	}
	length, ok := number(p)
	return unit + " " + span + "/" + length, ok
}

// host reads the received-by or agent of Via and Warning.
func host(p *scan) string {
	h := p.while(func(c byte) bool { return c != ' ' && c != '\t' && c != ',' && c != '(' })
	name, port, _ := strings.Cut(h, ":")
	if !isHostName(name) || strings.Trim(port, "0123456789") != "" {
		return ""
	}
	return h
}

func via(p *scan) (string, bool) {
	protocol, ok := product(p)
	start := p.i
	p.space()
	if !ok || p.i == start {
		return "", false
	}
	by := host(p)
	if by == "" {
		return "", false
	}
	p.space()
	if c := p.comment(); c != "" {
		return protocol + " " + by + " " + c, true
	}
	return protocol + " " + by, true
}

func warning(p *scan) (string, bool) {
	code := p.digits()
	start := p.i
	p.space()
	if p.i == start {
		return "", false
	}
	agent := host(p)
	p.space()
	text := p.quoted()
	if code == "" || len(code) > 3 || agent == "" || text == "" {
		return "", false
	}
	v := strings.Repeat("0", 3-len(code)) + code + " " + agent + " " + text
	p.space()
	if when := p.quoted(); when != "" {
		d, ok := date(when[1 : len(when)-1])
		if !ok {
			return "", false
		}
		v += ` "` + d[0] + `"`
	}
	return v, true
}

func trimmed(s string) ([]string, bool) {
	s = strings.TrimLeft(s, " \t")
	return []string{s}, s != ""
}

// _noSpace drops whitespace, which .NET allows anywhere in base64.
var _noSpace = strings.NewReplacer(" ", "", "\t", "")

func base64Bytes(s string) ([]string, bool) {
	b, err := base64.StdEncoding.DecodeString(_noSpace.Replace(s))
	return []string{base64.StdEncoding.EncodeToString(b)}, err == nil
}

// _directives are the Cache-Control directives in the order .NET writes them, whatever order
// the app gave; one it does not know goes last.
var _directives = []string{
	"no-store", "no-transform", "only-if-cached", "public", "must-revalidate", "proxy-revalidate",
	"no-cache", "max-age", "s-maxage", "max-stale", "min-fresh", "private",
}

func cacheControl(s string) ([]string, bool) {
	items, ok := listOf(nameValue)(s)
	if !ok || len(items) == 0 {
		return nil, ok
	}
	known := make(map[string]string, len(items))
	var rest []string
	for _, item := range items {
		name, value, valued := strings.Cut(item, "=")
		lower := strings.ToLower(name)
		switch lower {
		case "no-store", "no-transform", "only-if-cached", "public", "must-revalidate",
			"proxy-revalidate":
			if valued {
				return nil, false
			}
			known[lower] = lower
		case "max-age", "s-maxage", "max-stale", "min-fresh":
			if !valued && lower == "max-stale" {
				known[lower] = lower
				continue
			}
			n, err := strconv.ParseInt(value, 10, 32)
			if err != nil || value[0] == '-' || value[0] == '+' {
				return nil, false
			}
			known[lower] = lower + "=" + strconv.FormatInt(n, 10)
		case "no-cache", "private":
			if !valued {
				if known[lower] == "" {
					known[lower] = lower
				}
				continue
			}
			names, ok := listOf(token)(strings.ReplaceAll(strings.Trim(value, `"`), " ", ","))
			if !ok || len(names) == 0 || value[0] != '"' {
				return nil, false
			}
			known[lower] = lower + `="` + strings.Join(names, ", ") + `"`
		default:
			rest = append(rest, item)
		}
	}
	var out []string
	for _, d := range _directives {
		if v := known[d]; v != "" {
			out = append(out, v)
		}
	}
	return []string{strings.Join(append(out, rest...), ", ")}, true
}

func tagOrDate(s string) ([]string, bool) {
	if v, ok := one(entityTag)(s); ok && v[0] != "*" {
		return v, true
	}
	return date(s)
}

const _httpDate = "Mon, 02 Jan 2006 15:04:05 GMT"

// _dates are the forms .NET reads a date in (HttpDateParser) that Go's parser tells apart.
var _dates = []string{
	"Mon, 2 Jan 2006 15:4:5 GMT", "2 Jan 2006 15:4:5 GMT", "Mon, 2 Jan 2006 15:4:5 -0700",
	"2 Jan 2006 15:4:5 -0700", "Monday, 2-Jan-06 15:4:5 GMT", "Mon Jan _2 15:4:5 2006",
}

// _tightDate matches a date with the spaces .NET does not ask for left out or doubled.
var _tightDate = regexp.MustCompile(`^(?:([A-Za-z]{3}),)?\s*(\d{1,2})\s*([A-Za-z]{3})\s*` +
	`(\d{4})\s*(\d{1,2}:\d{1,2}:\d{1,2})\s*(GMT|[+-]\d{4})$`)

// date reads an HTTP date and writes it in the one form .NET does. A weekday that is not the
// date's makes .NET refuse it.
func date(s string) ([]string, bool) {
	s = strings.Trim(s, " \t")
	if m := _tightDate.FindStringSubmatch(s); m != nil {
		s = strings.Join(m[2:], " ")
		if m[1] != "" {
			s = m[1] + ", " + s
		}
	}
	for _, form := range _dates {
		t, err := time.Parse(form, s)
		// Go reads a fraction of a second no form has.
		if err != nil || strings.ContainsAny(s[min(len(s), len("Wednesday,")):], ".,") {
			continue
		}
		if strings.HasPrefix(form, "Mon") && !strings.HasPrefix(s, t.Weekday().String()[:3]) {
			return nil, false
		}
		return []string{t.UTC().Format(_httpDate)}, true
	}
	return nil, false
}

// uri reads a URI as .NET's Uri does and writes its escaped form: the scheme and host in lower
// case, no default port, at least "/" for a path, dot segments resolved, and what a URI may
// not hold percent-encoded. A URI with a part that takes more than that, such as credentials,
// stays as it is.
func uri(s string) ([]string, bool) {
	given := s
	s = strings.Trim(s, " \t")
	scheme, rest, colon := strings.Cut(s, ":")
	isHTTP := strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")
	switch {
	case s == "":
		return nil, false
	case !colon || !isScheme(scheme):
		return []string{escapeURI(given, false)}, true
	case strings.HasPrefix(rest, `\`) || strings.HasPrefix(rest, `/\`):
		return nil, false
	case !strings.HasPrefix(rest, "//") && !isHTTP:
		return []string{escapeURI(s, true)}, true
	case !strings.HasPrefix(rest, "//"):
		return []string{escapeURI(given, false)}, true
	}
	scheme, rest = strings.ToLower(scheme), rest[2:]
	end := strings.IndexAny(rest, `/?#\`)
	if end < 0 {
		end = len(rest)
	}
	name, port, _ := strings.Cut(rest[:end], ":")
	if !isHostName(name) || strings.Trim(port, "0123456789") != "" ||
		!isHTTP && strings.Contains(rest, `\`) {
		return []string{s}, true
	}
	if scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		port = ":" + port
	}
	tail := ""
	path := rest[end:]
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path, tail = path[:i], path[i:]
	}
	path = strings.ReplaceAll(path, `\`, "/")
	path = resolveDots(escapeURI(path, true)) + escapeURI(tail, true)
	return []string{scheme + "://" + strings.ToLower(name) + port + path}, true
}

func isScheme(s string) bool {
	return s != "" && isLetter(s[0]) && strings.IndexFunc(s, func(r rune) bool {
		return r > 0x7f || !isLetter(byte(r)) && !strings.ContainsRune("0123456789+-.", r)
	}) < 0
}

func isHostName(s string) bool {
	if s == "" || s[0] == '.' || strings.Contains(s, "..") {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return r > 0x7f || !isLetter(byte(r)) && !strings.ContainsRune("0123456789-_.", r)
	}) < 0
}

// resolveDots removes a path's . and .. segments.
func resolveDots(path string) string {
	if path == "" {
		return "/"
	}
	var out []string
	segments := strings.Split(path[1:], "/")
	for i, seg := range segments {
		last := i == len(segments)-1
		switch seg {
		case ".", "..":
			if seg == ".." && len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}

// escapeURI percent-encodes what may not stand in a URI, a % that begins no escape included,
// and under decode replaces the escapes of unreserved characters by the characters.
func escapeURI(s string, decode bool) string {
	const (
		reserved = ":/?#[]@!$&'()*+,;="
		hex      = "0123456789ABCDEF"
	)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				if decode && isUnreserved(byte(v)) {
					b.WriteByte(byte(v))
				} else {
					b.WriteString(s[i : i+3])
				}
				i += 2
				continue
			}
		}
		if isUnreserved(c) || strings.IndexByte(reserved, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return isLetter(c) || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0
}
