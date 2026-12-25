// Package hpackenc encodes HTTP/2 header blocks (RFC 7541) with the representation choices
// of a wiredin.HPACKPolicy: what is indexed, what enters the table, what is Huffman-coded.
// Those choices show on the wire, so they are part of a client's fingerprint.
package hpackenc

import (
	"math"
	"slices"
	"strings"

	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
)

const (
	_defaultTableSize = 4096 // RFC 9113 6.5.2
	_entryOverhead    = 32   // RFC 7541 4.1
	_shortCookie      = 20   // HPACKPolicy.NeverShortCookies
)

// Encoder writes the header blocks of one connection. It is not safe for concurrent use.
type Encoder struct {
	policy wiredin.HPACKPolicy
	limit  uint32 // policy.MaxTableSize, or the default
	table  dynamicTable
	// A size change is announced at the start of the next block. When the size went lower
	// in between, that lowest size is announced first (RFC 7541 4.2).
	sizeChanged bool
	minSize     uint32
}

// New returns an encoder for a connection whose peer has not yet sent its SETTINGS.
func New(p wiredin.HPACKPolicy) *Encoder {
	limit := p.MaxTableSize
	if limit == 0 {
		limit = _defaultTableSize
	}
	e := &Encoder{
		policy: p,
		limit:  limit,
		table:  dynamicTable{max: _defaultTableSize},
	}
	// The peer's decoder starts at the default, so a lower cap is announced in the first
	// block.
	if limit < _defaultTableSize {
		e.SetMaxDynamicTableSize(limit)
	}
	return e
}

// SetMaxDynamicTableSize applies the peer's SETTINGS_HEADER_TABLE_SIZE. The table takes the
// lower of n and the policy's cap, and the next block announces it. An encoder that never
// inserts ignores it, as .NET does.
func (e *Encoder) SetMaxDynamicTableSize(n uint32) {
	if n == math.MaxUint32 && e.policy.IgnoreMaxTableSize {
		return
	}
	n = min(n, e.limit)
	if e.policy.Insert == wiredin.InsertNone || n == e.table.max && !e.policy.AnnounceUnchanged {
		return
	}
	if !e.sizeChanged || n < e.minSize {
		e.minSize = n
	}
	e.sizeChanged = true
	e.table.resize(n)
}

// Append appends the header block that encodes fields to dst and returns the extended
// slice. Names must already be lowercase.
func (e *Encoder) Append(dst []byte, fields []wiredin.HeaderField) []byte {
	if e.sizeChanged {
		if e.minSize < e.table.max {
			dst = appendInt(dst, 5, 0x20, uint64(e.minSize))
		}
		dst = appendInt(dst, 5, 0x20, uint64(e.table.max))
		e.sizeChanged = false
	}
	for _, f := range fields {
		dst = e.appendField(dst, f.Name, f.Value)
	}
	return dst
}

func (e *Encoder) appendField(dst []byte, name, value string) []byte {
	never := slices.Contains(e.policy.Never, name) ||
		e.policy.NeverShortCookies && name == "cookie" && len(value) < _shortCookie
	static, staticName := staticLookup(name, value)
	if !never && e.policy.IndexStatic.Has(static) {
		return appendInt(dst, 7, 0x80, uint64(static))
	}
	dynamic, dynamicName := e.table.lookup(name, value)
	if !never && dynamic > 0 {
		return appendInt(dst, 7, 0x80, uint64(len(_staticTable)+dynamic))
	}
	nameIndex := staticName
	switch {
	case e.policy.Literal == wiredin.NameLast:
		nameIndex = e.lastNameIndex(name)
	case e.policy.Literal == wiredin.NameMatching && static > 0:
		nameIndex = static
	case nameIndex == 0 && dynamicName > 0:
		nameIndex = len(_staticTable) + dynamicName
	}
	switch {
	case never:
		dst = appendInt(dst, 4, 0x10, uint64(nameIndex))
	case e.inserts(name) && e.fits(name, value):
		dst = appendInt(dst, 6, 0x40, uint64(nameIndex))
		e.table.add(name, value)
	default:
		dst = appendInt(dst, 4, 0x00, uint64(nameIndex))
	}
	if nameIndex == 0 {
		dst = e.appendString(dst, name)
	}
	return e.appendString(dst, value)
}

// lastNameIndex returns the highest index whose entry has name: the oldest dynamic one,
// else the last static one; 0 for none.
func (e *Encoder) lastNameIndex(name string) int {
	if i := e.table.oldest(name); i > 0 {
		return len(_staticTable) + i
	}
	first, ok := _staticNames[name]
	if !ok {
		return 0
	}
	last := first
	for last < len(_staticTable) && _staticTable[last].name == name {
		last++
	}
	return last
}

func (e *Encoder) inserts(name string) bool {
	if slices.Contains(e.policy.NoIndex, name) {
		return false
	}
	switch e.policy.Insert {
	case wiredin.InsertAll:
		return true
	case wiredin.InsertRegular:
		return name == ":authority" || !strings.HasPrefix(name, ":")
	}
	return false
}

// fits reports whether the policy's MaxEntryPercent lets a field into the table.
func (e *Encoder) fits(name, value string) bool {
	percent := uint64(e.policy.MaxEntryPercent)
	size := entry{name: name, value: value}.size()
	return percent == 0 || uint64(size) <= uint64(e.table.max)*percent/100
}

func (e *Encoder) appendString(dst []byte, s string) []byte {
	n := hpack.HuffmanEncodeLength(s)
	switch {
	case e.policy.Huffman == wiredin.HuffmanAlways,
		e.policy.Huffman == wiredin.HuffmanShorter && n < uint64(len(s)):
		dst = appendInt(dst, 7, 0x80, n)
		return hpack.AppendHuffmanString(dst, s)
	}
	dst = appendInt(dst, 7, 0x00, uint64(len(s)))
	return append(dst, s...)
}

// appendInt appends v with an n-bit prefix after flags (RFC 7541 5.1).
func appendInt(dst []byte, n uint8, flags byte, v uint64) []byte {
	limit := uint64(1)<<n - 1
	if v < limit {
		return append(dst, flags|byte(v))
	}
	dst = append(dst, flags|byte(limit))
	v -= limit
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

type entry struct{ name, value string }

func (f entry) size() uint32 { return uint32(len(f.name) + len(f.value) + _entryOverhead) }

// dynamicTable holds entries oldest first; HPACK numbers them from the newest, 1-based.
type dynamicTable struct {
	entries   []entry
	size, max uint32
}

// add inserts an entry. One larger than the whole table empties it (RFC 7541 4.4).
func (t *dynamicTable) add(name, value string) {
	f := entry{name: name, value: value}
	t.entries = append(t.entries, f)
	t.size += f.size()
	t.evict()
}

func (t *dynamicTable) resize(size uint32) {
	t.max = size
	t.evict()
}

func (t *dynamicTable) evict() {
	n := 0
	for t.size > t.max {
		t.size -= t.entries[n].size()
		n++
	}
	t.entries = slices.Delete(t.entries, 0, n)
}

// lookup returns the index of the newest entry equal to name and value, and of the newest
// with that name; 0 for none.
func (t *dynamicTable) lookup(name, value string) (full, nameOnly int) {
	for i := len(t.entries) - 1; i >= 0; i-- {
		f := t.entries[i]
		if f.name != name {
			continue
		}
		index := len(t.entries) - i
		if f.value == value {
			return index, index
		}
		if nameOnly == 0 {
			nameOnly = index
		}
	}
	return 0, nameOnly
}

// oldest returns the index of the oldest entry with name; 0 for none.
func (t *dynamicTable) oldest(name string) int {
	for i, f := range t.entries {
		if f.name == name {
			return len(t.entries) - i
		}
	}
	return 0
}

// staticLookup returns the static index of the entry equal to name and value, and the
// first index with name, which a literal names; 0 for none.
func staticLookup(name, value string) (full, first int) {
	first, ok := _staticNames[name]
	if !ok {
		return 0, 0
	}
	// Entries that share a name are adjacent.
	for i := first; i <= len(_staticTable) && _staticTable[i-1].name == name; i++ {
		if _staticTable[i-1].value == value {
			return i, first
		}
	}
	return 0, first
}

// _staticNames maps each static-table name to its first index.
var _staticNames = func() map[string]int {
	m := make(map[string]int, len(_staticTable))
	for i, f := range _staticTable {
		if _, ok := m[f.name]; !ok {
			m[f.name] = i + 1
		}
	}
	return m
}()

// _staticTable is RFC 7541 Appendix A.
var _staticTable = [...]entry{
	{":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"},
	{":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"}, {":status", "200"},
	{":status", "204"}, {":status", "206"}, {":status", "304"}, {":status", "400"},
	{":status", "404"}, {":status", "500"}, {"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"}, {"accept-language", ""}, {"accept-ranges", ""},
	{"accept", ""}, {"access-control-allow-origin", ""}, {"age", ""}, {"allow", ""},
	{"authorization", ""}, {"cache-control", ""}, {"content-disposition", ""},
	{"content-encoding", ""}, {"content-language", ""}, {"content-length", ""},
	{"content-location", ""}, {"content-range", ""}, {"content-type", ""}, {"cookie", ""},
	{"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""},
	{"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""}, {"if-range", ""},
	{"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""},
	{"max-forwards", ""}, {"proxy-authenticate", ""}, {"proxy-authorization", ""},
	{"range", ""}, {"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""},
	{"set-cookie", ""}, {"strict-transport-security", ""}, {"transfer-encoding", ""},
	{"user-agent", ""}, {"vary", ""}, {"via", ""}, {"www-authenticate", ""},
}
