package transcript

import (
	"errors"
	"fmt"

	"golang.org/x/net/http2/hpack"
)

// HPACKRep is how an encoder represented one field (RFC 7541 6).
type HPACKRep string

const (
	RepIndexed     HPACKRep = "indexed"     // 6.1
	RepIncremental HPACKRep = "incremental" // 6.2.1, literal with incremental indexing
	RepWithout     HPACKRep = "without"     // 6.2.2, literal without indexing
	RepNever       HPACKRep = "never"       // 6.2.3, literal never indexed
	RepSizeUpdate  HPACKRep = "size_update" // 6.3, dynamic table size update
)

// HPACKField is one representation in a header block. Name and Value are
// resolved through the tables for indexed names and fields.
type HPACKField struct {
	Rep HPACKRep `json:"rep"`
	// Index is the table entry of an indexed field or of a literal's name;
	// 0 for a literal name.
	Index        int    `json:"index,omitempty"`
	Name         string `json:"name,omitempty"`
	Value        string `json:"value,omitempty"`
	HuffmanName  bool   `json:"huffman_name,omitempty"`
	HuffmanValue bool   `json:"huffman_value,omitempty"`
	Size         uint32 `json:"size,omitempty"` // a size update's new maximum
}

var _errTruncated = errors.New("truncated block")

// HPACKWalker reads header blocks as a decoder does, keeping the dynamic
// table across blocks, but reports each field's representation, which
// x/net's decoder hides.
type HPACKWalker struct {
	dynamic   []hpackEntry // newest first
	size, max uint32
}

type hpackEntry struct{ name, value string }

func (e hpackEntry) size() uint32 { return uint32(len(e.name) + len(e.value) + 32) }

// NewHPACKWalker returns a walker whose dynamic table starts at maxSize
// octets, 4096 unless the peer's SETTINGS_HEADER_TABLE_SIZE said otherwise
// before its first block.
func NewHPACKWalker(maxSize uint32) *HPACKWalker {
	return &HPACKWalker{max: maxSize}
}

// Walk reads one complete header block (HEADERS plus any CONTINUATION).
func (w *HPACKWalker) Walk(block []byte) ([]HPACKField, error) {
	var fields []HPACKField
	for len(block) > 0 {
		f, n, err := w.field(block)
		if err != nil {
			return fields, fmt.Errorf("field %d: %w", len(fields), err)
		}
		fields = append(fields, f)
		block = block[n:]
	}
	return fields, nil
}

func (w *HPACKWalker) field(b []byte) (HPACKField, int, error) {
	var (
		f      HPACKField
		prefix uint8
	)
	switch c := b[0]; {
	case c&0x80 != 0:
		idx, n, err := readInt(b, 7)
		if err != nil {
			return f, 0, err
		}
		e, err := w.entry(idx)
		if err != nil {
			return f, 0, err
		}
		return HPACKField{Rep: RepIndexed, Index: int(idx), Name: e.name, Value: e.value}, n, nil
	case c&0xc0 == 0x40:
		f.Rep, prefix = RepIncremental, 6
	case c&0xe0 == 0x20:
		size, n, err := readInt(b, 5)
		if err != nil {
			return f, 0, err
		}
		w.max = uint32(size)
		w.evict(0)
		return HPACKField{Rep: RepSizeUpdate, Size: uint32(size)}, n, nil
	case c&0xf0 == 0x10:
		f.Rep, prefix = RepNever, 4
	default:
		f.Rep, prefix = RepWithout, 4
	}
	idx, n, err := readInt(b, prefix)
	if err != nil {
		return f, 0, err
	}
	f.Index = int(idx)
	if idx == 0 {
		var m int
		f.Name, f.HuffmanName, m, err = readString(b[n:])
		if err != nil {
			return f, 0, err
		}
		n += m
	} else {
		e, err := w.entry(idx)
		if err != nil {
			return f, 0, err
		}
		f.Name = e.name
	}
	v, huff, m, err := readString(b[n:])
	if err != nil {
		return f, 0, err
	}
	f.Value, f.HuffmanValue = v, huff
	if f.Rep == RepIncremental {
		w.insert(hpackEntry{name: f.Name, value: f.Value})
	}
	return f, n + m, nil
}

func (w *HPACKWalker) entry(idx uint64) (hpackEntry, error) {
	switch {
	case idx == 0:
		return hpackEntry{}, errors.New("index 0")
	case idx <= uint64(len(_staticTable)):
		return _staticTable[idx-1], nil
	case idx-uint64(len(_staticTable)) <= uint64(len(w.dynamic)):
		return w.dynamic[idx-uint64(len(_staticTable))-1], nil
	}
	return hpackEntry{}, fmt.Errorf("index %d beyond the tables (%d dynamic entries)", idx, len(w.dynamic))
}

func (w *HPACKWalker) insert(e hpackEntry) {
	w.evict(e.size())
	if e.size() > w.max {
		return // an entry larger than the table empties it (4.4)
	}
	w.dynamic = append([]hpackEntry{e}, w.dynamic...)
	w.size += e.size()
}

// evict drops the oldest entries until room more octets fit.
func (w *HPACKWalker) evict(room uint32) {
	for len(w.dynamic) > 0 && w.size+room > w.max {
		last := w.dynamic[len(w.dynamic)-1]
		w.dynamic = w.dynamic[:len(w.dynamic)-1]
		w.size -= last.size()
	}
}

// readInt reads an integer with an n-bit prefix (5.1) and returns it with
// the octets it took.
func readInt(b []byte, n uint8) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, _errTruncated
	}
	limit := uint64(1)<<n - 1
	v := uint64(b[0]) & limit
	if v < limit {
		return v, 1, nil
	}
	for i, shift := 1, uint(0); i < len(b); i, shift = i+1, shift+7 {
		if shift > 56 {
			return 0, 0, errors.New("integer overflow")
		}
		v += uint64(b[i]&0x7f) << shift
		if b[i]&0x80 == 0 {
			return v, i + 1, nil
		}
	}
	return 0, 0, _errTruncated
}

// readString reads a string literal (5.2).
func readString(b []byte) (s string, huffman bool, n int, err error) {
	if len(b) == 0 {
		return "", false, 0, _errTruncated
	}
	huffman = b[0]&0x80 != 0
	length, n, err := readInt(b, 7)
	if err != nil {
		return "", false, 0, err
	}
	if uint64(len(b)-n) < length {
		return "", false, 0, _errTruncated
	}
	raw := b[n : n+int(length)]
	n += int(length)
	if !huffman {
		return string(raw), false, n, nil
	}
	s, err = hpack.HuffmanDecodeToString(raw)
	if err != nil {
		return "", false, 0, fmt.Errorf("huffman: %w", err)
	}
	return s, true, n, nil
}

// _staticTable is RFC 7541 Appendix A.
var _staticTable = [...]hpackEntry{
	{":authority", ""},
	{":method", "GET"},
	{":method", "POST"},
	{":path", "/"},
	{":path", "/index.html"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "200"},
	{":status", "204"},
	{":status", "206"},
	{":status", "304"},
	{":status", "400"},
	{":status", "404"},
	{":status", "500"},
	{"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"},
	{"accept-language", ""},
	{"accept-ranges", ""},
	{"accept", ""},
	{"access-control-allow-origin", ""},
	{"age", ""},
	{"allow", ""},
	{"authorization", ""},
	{"cache-control", ""},
	{"content-disposition", ""},
	{"content-encoding", ""},
	{"content-language", ""},
	{"content-length", ""},
	{"content-location", ""},
	{"content-range", ""},
	{"content-type", ""},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"expect", ""},
	{"expires", ""},
	{"from", ""},
	{"host", ""},
	{"if-match", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"if-range", ""},
	{"if-unmodified-since", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"max-forwards", ""},
	{"proxy-authenticate", ""},
	{"proxy-authorization", ""},
	{"range", ""},
	{"referer", ""},
	{"refresh", ""},
	{"retry-after", ""},
	{"server", ""},
	{"set-cookie", ""},
	{"strict-transport-security", ""},
	{"transfer-encoding", ""},
	{"user-agent", ""},
	{"vary", ""},
	{"via", ""},
	{"www-authenticate", ""},
}
