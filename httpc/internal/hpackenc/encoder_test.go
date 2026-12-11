package hpackenc

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
)

// _referencePolicies are the policies the reference encoder used for the test vectors.
var _referencePolicies = map[string]wiredin.HPACKPolicy{
	"dotnet": {
		Huffman:     wiredin.HuffmanNever,
		IndexStatic: wiredin.StaticRange{First: 1, Last: 14},
		Insert:      wiredin.InsertNone,
	},
	"okhttp": {
		Huffman:     wiredin.HuffmanShorter,
		IndexStatic: wiredin.StaticRange{First: 2, Last: 7},
		Insert:      wiredin.InsertRegular,
	},
	"chromium": {
		Huffman:     wiredin.HuffmanShorter,
		IndexStatic: wiredin.StaticRange{First: 1, Last: 61},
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
	raw := func(r wiredin.StaticRange, i wiredin.Insert) wiredin.HPACKPolicy {
		return wiredin.HPACKPolicy{Huffman: wiredin.HuffmanNever, IndexStatic: r, Insert: i}
	}
	all := wiredin.StaticRange{First: 1, Last: 61}
	pseudo := wiredin.StaticRange{First: 1, Last: 14}
	none := wiredin.StaticRange{}

	tests := []struct {
		name   string
		policy wiredin.HPACKPolicy
		prime  [][]wiredin.HeaderField // blocks encoded first, output dropped
		sizes  []uint32                // applied before give
		give   []wiredin.HeaderField
		want   string
	}{
		{
			name:   "static match in range is indexed",
			policy: raw(all, wiredin.InsertNone),
			give:   fields(":method", "GET"),
			want:   "82",
		},
		{
			name:   "static match outside range keeps its name index",
			policy: raw(pseudo, wiredin.InsertNone),
			give:   fields("accept-encoding", "gzip, deflate"),
			want:   "0f010d" + hex.EncodeToString([]byte("gzip, deflate")),
		},
		{
			name:   "empty range indexes nothing",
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
			name:   "inserted field is indexed next time",
			policy: raw(none, wiredin.InsertRegular),
			prime:  blocks(fields("x-a", "b")),
			give:   fields("x-a", "b"),
			want:   "be",
		},
		{
			name:   "dynamic match is indexed although outside the static range",
			policy: raw(wiredin.StaticRange{First: 2, Last: 7}, wiredin.InsertRegular),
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
				Huffman:       wiredin.HuffmanNever,
				Insert:        wiredin.InsertNone,
				LastNameMatch: true,
			},
			give: fields(":path", "/x"),
			want: "05022f78",
		},
		{
			name: "last name match takes the oldest dynamic entry over a static one",
			policy: wiredin.HPACKPolicy{
				Huffman:       wiredin.HuffmanNever,
				Insert:        wiredin.InsertRegular,
				LastNameMatch: true,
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
			IndexStatic:  wiredin.StaticRange{First: 1, Last: 61},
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
