package hpackenc

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
)

// _referencePolicies are the policies the reference encoder used for the test vectors.
var _referencePolicies = map[string]wiredin.HPACKPolicy{
	"dotnet": {
		Huffman:     wiredin.HuffmanNever,
		IndexStatic: wiredin.StaticSpan(1, 14),
		Insert:      wiredin.InsertNone,
	},
	"okhttp": {
		Huffman:     wiredin.HuffmanShorter,
		IndexStatic: wiredin.StaticSpan(2, 7),
		Insert:      wiredin.InsertRegular,
	},
	"chromium": {
		Huffman:     wiredin.HuffmanShorter,
		IndexStatic: wiredin.StaticSpan(1, 61),
		Insert:      wiredin.InsertRegular,
	},
}

// vector is one scenario's blocks from the reference encoder under one policy. Sizes are
// SETTINGS_HEADER_TABLE_SIZE values applied before the block.
type vector struct {
	Policy   string `json:"policy"`
	Scenario string `json:"scenario"`
	Steps    []struct {
		Sizes  []uint32              `json:"sizes"`
		Fields []wiredin.HeaderField `json:"fields"`
		Want   string                `json:"want"`
	} `json:"steps"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func fields(kv ...string) []wiredin.HeaderField {
	out := make([]wiredin.HeaderField, 0, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		out = append(out, wiredin.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

func blocks(bs ...[]wiredin.HeaderField) [][]wiredin.HeaderField { return bs }

func TestAppend(t *testing.T) {
	raw := func(r wiredin.StaticSet, i wiredin.Insert) wiredin.HPACKPolicy {
		return wiredin.HPACKPolicy{Huffman: wiredin.HuffmanNever, IndexStatic: r, Insert: i}
	}
	all := wiredin.StaticSpan(1, 61)
	pseudo := wiredin.StaticSpan(1, 14)
	none := wiredin.StaticSet(0)

	tests := []struct {
		name   string
		policy wiredin.HPACKPolicy
		prime  [][]wiredin.HeaderField // blocks encoded first, output dropped
		sizes  []uint32                // applied before give
		give   []wiredin.HeaderField
		want   string
	}{
		{
			name:   "static match in the set is indexed",
			policy: raw(all, wiredin.InsertNone),
			give:   fields(":method", "GET"),
			want:   "82",
		},
		{
			name: "NoIndex keeps a name out of the table, as a plain literal",
			policy: wiredin.HPACKPolicy{
				Huffman:     wiredin.HuffmanNever,
				IndexStatic: all,
				Insert:      wiredin.InsertAll,
				NoIndex:     []string{":path"},
			},
			prime: blocks(fields(":path", "/a", "x-a", "1")),
			give:  fields(":path", "/", ":path", "/a", "x-a", "1"),
			want:  "84" + "04022f61" + "be",
		},
		{
			name: "AnnounceUnchanged repeats a size the table already has",
			policy: wiredin.HPACKPolicy{
				Huffman:           wiredin.HuffmanNever,
				IndexStatic:       all,
				Insert:            wiredin.InsertAll,
				MaxTableSize:      4096,
				AnnounceUnchanged: true,
			},
			sizes: []uint32{65536},
			give:  fields(":method", "GET"),
			want:  "3fe11f" + "82",
		},
		{
			name: "AnnounceUnchanged says nothing the peer did not ask for",
			policy: wiredin.HPACKPolicy{
				Huffman:           wiredin.HuffmanNever,
				IndexStatic:       all,
				Insert:            wiredin.InsertAll,
				MaxTableSize:      4096,
				AnnounceUnchanged: true,
			},
			give: fields(":method", "GET"),
			want: "82",
		},
		{
			name: "NeverShortCookies spares a cookie of 20 bytes",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever, IndexStatic: all, Insert: wiredin.InsertAll,
				NeverShortCookies: true,
			},
			give: fields("cookie", "a=1", "cookie", "a=345678901234567890"),
			want: "1f1103613d31" + "6014" + "613d333435363738393031323334353637383930",
		},
		{
			name: "MaxEntryPercent keeps a large field out of the table",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever, IndexStatic: all, Insert: wiredin.InsertAll,
				MaxTableSize: 100, MaxEntryPercent: 50,
			},
			// 32 + 3 + 15 is half of the table, and one byte more is above it.
			give: fields("x-a", strings.Repeat("a", 15), "x-b", strings.Repeat("b", 16)),
			want: "3f45" + "4003782d61" + "0f" + strings.Repeat("61", 15) +
				"0003782d62" + "10" + strings.Repeat("62", 16),
		},
		{
			name:   "static match outside the set keeps its name index",
			policy: raw(pseudo, wiredin.InsertNone),
			give:   fields("accept-encoding", "gzip, deflate"),
			want:   "0f010d" + hex.EncodeToString([]byte("gzip, deflate")),
		},
		{
			name:   "empty set indexes nothing",
			policy: raw(none, wiredin.InsertNone),
			give:   fields(":method", "GET"),
			want:   "0203474554",
		},
		{
			name:   "literal names the matching static entry, not the first",
			policy: raw(none, wiredin.InsertNone),
			give:   fields(":method", "POST"),
			want:   "0304504f5354",
		},
		{
			name: "NameFirst names the first static entry with the name",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever,
				Insert:  wiredin.InsertNone,
				Literal: wiredin.NameFirst,
			},
			give: fields(":method", "POST"),
			want: "0204504f5354",
		},
		{
			name: "a set that skips an entry sends its match as a literal",
			policy: wiredin.HPACKPolicy{
				Huffman:     wiredin.HuffmanNever,
				IndexStatic: wiredin.StaticIndexes(2, 3, 4, 6, 7),
				Insert:      wiredin.InsertNone,
				Literal:     wiredin.NameFirst,
			},
			give: fields(":method", "POST", ":path", "/", ":path", "/index.html",
				":scheme", "http"),
			want: "83" + "84" + "040b" + hex.EncodeToString([]byte("/index.html")) + "86",
		},
		{
			name:   "the same set names a skipped match by itself under NameMatching",
			policy: raw(wiredin.StaticIndexes(2, 3, 4, 6, 7), wiredin.InsertNone),
			give:   fields(":path", "/index.html"),
			want:   "050b" + hex.EncodeToString([]byte("/index.html")),
		},
		{
			name:   "inserted field is indexed next time",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields("x-a", "b")),
			give:   fields("x-a", "b"),
			want:   "be",
		},
		{
			name:   "dynamic match is indexed although outside the static set",
			policy: raw(wiredin.StaticSpan(2, 7), wiredin.InsertRegular),
			prime:  blocks(fields("accept-encoding", "gzip, deflate")),
			give:   fields("accept-encoding", "gzip, deflate"),
			want:   "be",
		},
		{
			name:   "regular insert skips pseudo-headers",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields(":path", "/x")),
			give:   fields(":path", "/x"),
			want:   "04022f78",
		},
		{
			name:   "regular insert takes :authority",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields(":authority", "a.b")),
			give:   fields(":authority", "a.b"),
			want:   "be",
		},
		{
			name:   "insert all takes pseudo-headers",
			policy: raw(none, wiredin.InsertAll),
			prime:  blocks(fields(":path", "/x")),
			give:   fields(":path", "/x"),
			want:   "be",
		},
		{
			name:   "insert none never inserts",
			policy: raw(none, wiredin.InsertNone),
			prime:  blocks(fields("x-a", "b")),
			give:   fields("x-a", "b"),
			want:   "0003782d610162",
		},
		{
			name:   "dynamic name when the static table lacks it",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields("x-a", "b")),
			give:   fields("x-a", "c"),
			want:   "7e0163",
		},
		{
			name:   "static name before a dynamic one",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields("user-agent", "a")),
			give:   fields("user-agent", "b"),
			want:   "7a0162",
		},
		{
			name:   "older dynamic match",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields("x-a", "b", "x-a", "c")),
			give:   fields("x-a", "b"),
			want:   "bf",
		},
		{
			name: "never-indexed and not inserted",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever,
				Insert:  wiredin.InsertAll,
				Never:   []string{"authorization"},
			},
			prime: blocks(fields("authorization", "t")),
			give:  fields("authorization", "t"),
			want:  "1f080174",
		},
		{
			name: "never-indexed over a static match",
			policy: wiredin.HPACKPolicy{
				Huffman:     wiredin.HuffmanNever,
				IndexStatic: all,
				Insert:      wiredin.InsertRegular,
				Never:       []string{"accept-encoding"},
			},
			give: fields("accept-encoding", "gzip, deflate"),
			want: "1f010d" + hex.EncodeToString([]byte("gzip, deflate")),
		},
		{
			name: "never-indexed new name",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever,
				Insert:  wiredin.InsertRegular,
				Never:   []string{"x-secret"},
			},
			give: fields("x-secret", "s"),
			want: "1008782d7365637265740173",
		},
		{
			name: "huffman when shorter",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanShorter,
				Insert:  wiredin.InsertNone,
			},
			give: fields(":authority", "www.example.com"),
			want: "018cf1e3c2e5f23a6ba0ab90f4ff", // RFC 7541 C.4.1
		},
		{
			name:   "huffman never",
			policy: raw(none, wiredin.InsertNone),
			give:   fields(":authority", "www.example.com"),
			want:   "010f" + hex.EncodeToString([]byte("www.example.com")),
		},
		{
			// "x-a" codes to 18 bits, three bytes: equal is not shorter.
			name: "huffman only when strictly shorter",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanShorter,
				Insert:  wiredin.InsertNone,
			},
			give: fields("x-a", "~~"),
			want: "0003782d61027e7e",
		},
		{
			// Equal for the name, longer for the value.
			name: "huffman always",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanAlways,
				Insert:  wiredin.InsertNone,
			},
			give: fields("x-a", "~~"),
			want: "0083f2b0ff84ffefff7f",
		},
		{
			name: "last name match takes the last static entry",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever,
				Insert:  wiredin.InsertNone,
				Literal: wiredin.NameLast,
			},
			give: fields(":path", "/x"),
			want: "05022f78",
		},
		{
			name: "last name match takes the oldest dynamic entry over a static one",
			policy: wiredin.HPACKPolicy{
				Huffman: wiredin.HuffmanNever,
				Insert:  wiredin.InsertRegular,
				Literal: wiredin.NameLast,
			},
			prime: blocks(fields("user-agent", "a", "user-agent", "b")),
			give:  fields("user-agent", "c"),
			want:  "7f000163",
		},
		{
			name:   "lowered size is announced",
			policy: raw(none, wiredin.InsertRegular),
			sizes:  []uint32{0},
			want:   "20",
		},
		{
			name:   "lowered size evicts",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields("x-a", "b")),
			sizes:  []uint32{0},
			give:   fields("x-a", "b"),
			want:   "204003782d610162",
		},
		{
			name:   "lowest size before the final one",
			policy: raw(none, wiredin.InsertRegular),
			sizes:  []uint32{0, 1024},
			want:   "203fe107",
		},
		{
			name:   "lowered and restored size",
			policy: raw(none, wiredin.InsertRegular),
			sizes:  []uint32{0, 4096},
			want:   "203fe11f",
		},
		{
			name:   "unchanged size is not announced",
			policy: raw(none, wiredin.InsertRegular),
			sizes:  []uint32{4096},
			want:   "",
		},
		{
			name:   "size above the default cap",
			policy: raw(none, wiredin.InsertRegular),
			sizes:  []uint32{8192},
			want:   "",
		},
		{
			name: "size up to a larger cap",
			policy: wiredin.HPACKPolicy{
				Huffman:      wiredin.HuffmanNever,
				Insert:       wiredin.InsertRegular,
				MaxTableSize: 16384,
			},
			sizes: []uint32{65536},
			want:  "3fe17f",
		},
		{
			name: "cap below the default in the first block",
			policy: wiredin.HPACKPolicy{
				Huffman:      wiredin.HuffmanNever,
				Insert:       wiredin.InsertRegular,
				MaxTableSize: 256,
			},
			want: "3fe101",
		},
		{
			name:   "insert none ignores the table size",
			policy: raw(pseudo, wiredin.InsertNone),
			sizes:  []uint32{0},
			give:   fields(":method", "GET"),
			want:   "82",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := New(tt.policy)
			for _, b := range tt.prime {
				e.Append(nil, b)
			}
			for _, n := range tt.sizes {
				e.SetMaxDynamicTableSize(n)
			}
			if got := hex.EncodeToString(e.Append(nil, tt.give)); got != tt.want {
				t.Errorf("Append = %s, want %s", got, tt.want)
			}
		})
	}
}

// TestDotNetPresetStaticSet checks .NET's encoder as its source writes a request: GET,
// POST, "/" and the schemes indexed, any other path a literal named by :path's first
// entry (4), never by "/index.html"'s own (5).
func TestDotNetPresetStaticSet(t *testing.T) {
	p, err := wiredin.Preset("dotnet")
	if err != nil {
		t.Fatal(err)
	}
	e := New(p.HTTP.H2.HPACK)
	tests := []struct {
		give []wiredin.HeaderField
		want string
	}{
		{give: fields(":method", "GET", ":scheme", "https", ":path", "/"), want: "828784"},
		{give: fields(":method", "POST", ":scheme", "http"), want: "8386"},
		{
			give: fields(":path", "/index.html"),
			want: "040b" + hex.EncodeToString([]byte("/index.html")),
		},
		{give: fields(":method", "PUT"), want: "0203" + hex.EncodeToString([]byte("PUT"))},
		{
			give: fields(":authority", ""),
			want: "0100",
		},
	}
	for _, tt := range tests {
		if got := hex.EncodeToString(e.Append(nil, tt.give)); got != tt.want {
			t.Errorf("Append(%q) = %s, want %s", tt.give, got, tt.want)
		}
	}
}

func TestAppendMatchesReference(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.Policy+"/"+v.Scenario, func(t *testing.T) {
			e := New(_referencePolicies[v.Policy])
			for i, s := range v.Steps {
				for _, n := range s.Sizes {
					e.SetMaxDynamicTableSize(n)
				}
				if got := hex.EncodeToString(e.Append(nil, s.Fields)); got != s.Want {
					t.Fatalf("block %d = %s, want %s", i, got, s.Want)
				}
			}
		})
	}
}

// TestAppendRoundTrip decodes every block with x/net's decoder, which shares the dynamic
// table state across a scenario's blocks as a peer would.
func TestAppendRoundTrip(t *testing.T) {
	policies := map[string]wiredin.HPACKPolicy{
		"never-indexed and small cap": {
			Huffman:      wiredin.HuffmanShorter,
			IndexStatic:  wiredin.StaticSpan(1, 61),
			Insert:       wiredin.InsertAll,
			Never:        []string{"cookie", "authorization"},
			MaxTableSize: 512,
		},
		"large cap": {
			Huffman:      wiredin.HuffmanNever,
			Insert:       wiredin.InsertAll,
			MaxTableSize: 16384,
		},
	}
	for name, p := range _referencePolicies {
		policies[name] = p
	}

	var scenarios []vector
	for _, v := range loadVectors(t) {
		if v.Policy == "chromium" {
			scenarios = append(scenarios, v)
		}
	}
	// Two size changes between blocks, which the reference encoder announces as one.
	twice := scenarios[0]
	twice.Scenario = "two size changes"
	twice.Steps = append(twice.Steps[:1:1], twice.Steps...)
	twice.Steps[1].Sizes = []uint32{0, 1024}
	scenarios = append(scenarios, twice)

	for name, p := range policies {
		for _, v := range scenarios {
			t.Run(name+"/"+v.Scenario, func(t *testing.T) {
				e := New(p)
				d := hpack.NewDecoder(_defaultTableSize, nil)
				for i, s := range v.Steps {
					for _, n := range s.Sizes {
						e.SetMaxDynamicTableSize(n)
						d.SetAllowedMaxDynamicTableSize(n)
					}
					decoded, err := d.DecodeFull(e.Append(nil, s.Fields))
					if err != nil {
						t.Fatalf("block %d: %v", i, err)
					}
					got := make([]wiredin.HeaderField, 0, len(decoded))
					for _, f := range decoded {
						got = append(got, wiredin.HeaderField{Name: f.Name, Value: f.Value})
					}
					if !reflect.DeepEqual(got, s.Fields) {
						t.Fatalf("block %d decodes to %q, want %q", i, got, s.Fields)
					}
				}
			})
		}
	}
}

// TestIgnoreMaxTableSize checks that a table size of 2^32-1 is announced as the encoder's cap,
// or dropped under IgnoreMaxTableSize.
func TestIgnoreMaxTableSize(t *testing.T) {
	for _, ignore := range []bool{false, true} {
		e := New(wiredin.HPACKPolicy{MaxTableSize: 16384, IgnoreMaxTableSize: ignore})
		e.SetMaxDynamicTableSize(math.MaxUint32)
		block := e.Append(nil, []wiredin.HeaderField{{Name: "a", Value: "b"}})
		if announced := block[0]&0xe0 == 0x20; announced == ignore {
			t.Errorf("IgnoreMaxTableSize = %v: block %x announces a size = %v", ignore, block, announced)
		}
	}
}
