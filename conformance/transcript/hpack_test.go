package transcript

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestHPACKWalkerRFC7541 walks the examples of RFC 7541 Appendix C. Each
// test is a sequence of blocks on one connection, so later blocks exercise
// the dynamic table the earlier ones built.
func TestHPACKWalkerRFC7541(t *testing.T) {
	const (
		date21 = "Mon, 21 Oct 2013 20:13:21 GMT"
		date22 = "Mon, 21 Oct 2013 20:13:22 GMT"
		loc    = "https://www.example.com"
	)
	tests := []struct {
		name    string
		maxSize uint32
		give    []string
		want    [][]HPACKField
		wantErr bool // the last block fails
	}{
		{
			name:    "C.2.1 literal with indexing",
			maxSize: 4096,
			give:    []string{"400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572"},
			want:    [][]HPACKField{{{Rep: RepIncremental, Name: "custom-key", Value: "custom-header"}}},
		},
		{
			name:    "C.2.2 literal without indexing",
			maxSize: 4096,
			give:    []string{"040c 2f73 616d 706c 652f 7061 7468"},
			want:    [][]HPACKField{{{Rep: RepWithout, Index: 4, Name: ":path", Value: "/sample/path"}}},
		},
		{
			name:    "C.2.3 literal never indexed",
			maxSize: 4096,
			give:    []string{"1008 7061 7373 776f 7264 0673 6563 7265 74"},
			want:    [][]HPACKField{{{Rep: RepNever, Name: "password", Value: "secret"}}},
		},
		{
			name:    "C.2.4 indexed",
			maxSize: 4096,
			give:    []string{"82"},
			want:    [][]HPACKField{{{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"}}},
		},
		{
			name:    "C.3 requests without Huffman",
			maxSize: 4096,
			give: []string{
				"8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
				"8286 84be 5808 6e6f 2d63 6163 6865",
				"8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
			},
			want: [][]HPACKField{
				{
					{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
					{Rep: RepIndexed, Index: 6, Name: ":scheme", Value: "http"},
					{Rep: RepIndexed, Index: 4, Name: ":path", Value: "/"},
					{Rep: RepIncremental, Index: 1, Name: ":authority", Value: "www.example.com"},
				},
				{
					{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
					{Rep: RepIndexed, Index: 6, Name: ":scheme", Value: "http"},
					{Rep: RepIndexed, Index: 4, Name: ":path", Value: "/"},
					{Rep: RepIndexed, Index: 62, Name: ":authority", Value: "www.example.com"},
					{Rep: RepIncremental, Index: 24, Name: "cache-control", Value: "no-cache"},
				},
				{
					{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
					{Rep: RepIndexed, Index: 7, Name: ":scheme", Value: "https"},
					{Rep: RepIndexed, Index: 5, Name: ":path", Value: "/index.html"},
					{Rep: RepIndexed, Index: 63, Name: ":authority", Value: "www.example.com"},
					{Rep: RepIncremental, Name: "custom-key", Value: "custom-value"},
				},
			},
		},
		{
			name:    "C.4 requests with Huffman",
			maxSize: 4096,
			give: []string{
				"8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
				"8286 84be 5886 a8eb 1064 9cbf",
				"8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
			},
			want: [][]HPACKField{
				{
					{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
					{Rep: RepIndexed, Index: 6, Name: ":scheme", Value: "http"},
					{Rep: RepIndexed, Index: 4, Name: ":path", Value: "/"},
					{Rep: RepIncremental, Index: 1, Name: ":authority", Value: "www.example.com", HuffmanValue: true},
				},
				{
					{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
					{Rep: RepIndexed, Index: 6, Name: ":scheme", Value: "http"},
					{Rep: RepIndexed, Index: 4, Name: ":path", Value: "/"},
					{Rep: RepIndexed, Index: 62, Name: ":authority", Value: "www.example.com"},
					{Rep: RepIncremental, Index: 24, Name: "cache-control", Value: "no-cache", HuffmanValue: true},
				},
				{
					{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
					{Rep: RepIndexed, Index: 7, Name: ":scheme", Value: "https"},
					{Rep: RepIndexed, Index: 5, Name: ":path", Value: "/index.html"},
					{Rep: RepIndexed, Index: 63, Name: ":authority", Value: "www.example.com"},
					{Rep: RepIncremental, Name: "custom-key", Value: "custom-value", HuffmanName: true, HuffmanValue: true},
				},
			},
		},
		{
			// A 256-octet table: the later blocks resolve indices only right
			// if the earlier insertions evicted the oldest entries.
			name:    "C.5 responses with eviction",
			maxSize: 256,
			give: []string{
				"4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133" +
					"2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70" +
					"6c65 2e63 6f6d",
				"4803 3330 37c1 c0bf",
				"88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d" +
					"54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049" +
					"5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e" +
					"3d31 c0",
			},
			want: [][]HPACKField{
				{
					{Rep: RepIncremental, Index: 8, Name: ":status", Value: "302"},
					{Rep: RepIncremental, Index: 24, Name: "cache-control", Value: "private"},
					{Rep: RepIncremental, Index: 33, Name: "date", Value: date21},
					{Rep: RepIncremental, Index: 46, Name: "location", Value: loc},
				},
				{
					{Rep: RepIncremental, Index: 8, Name: ":status", Value: "307"},
					{Rep: RepIndexed, Index: 65, Name: "cache-control", Value: "private"},
					{Rep: RepIndexed, Index: 64, Name: "date", Value: date21},
					{Rep: RepIndexed, Index: 63, Name: "location", Value: loc},
				},
				{
					{Rep: RepIndexed, Index: 8, Name: ":status", Value: "200"},
					{Rep: RepIndexed, Index: 65, Name: "cache-control", Value: "private"},
					{Rep: RepIncremental, Index: 33, Name: "date", Value: date22},
					{Rep: RepIndexed, Index: 64, Name: "location", Value: loc},
					{Rep: RepIncremental, Index: 26, Name: "content-encoding", Value: "gzip"},
					{Rep: RepIncremental, Index: 55, Name: "set-cookie", Value: "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
					// Not in the RFC: after the evictions the table holds
					// set-cookie, content-encoding and date22, newest first.
					{Rep: RepIndexed, Index: 64, Name: "date", Value: date22},
				},
			},
		},
		{
			name:    "size updates shrink and regrow the table",
			maxSize: 4096,
			give: []string{
				"4003 6162 6303 7879 7a", // abc: xyz, inserted
				"20be",                   // size update 0 evicts it; index 62 is then out of range
			},
			want: [][]HPACKField{
				{{Rep: RepIncremental, Name: "abc", Value: "xyz"}},
				{{Rep: RepSizeUpdate}},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewHPACKWalker(tt.maxSize)
			for i, give := range tt.give {
				got, err := w.Walk(unhex(t, give))
				if wantErr := tt.wantErr && i == len(tt.give)-1; (err != nil) != wantErr {
					t.Fatalf("block %d: error %v, want an error: %v", i, err, wantErr)
				}
				if !reflect.DeepEqual(got, tt.want[i]) {
					t.Errorf("block %d:\n got %+v\nwant %+v", i, got, tt.want[i])
				}
			}
		})
	}
}

func TestHPACKWalkerErrors(t *testing.T) {
	tests := []struct {
		name string
		give string
	}{
		{name: "index 0", give: "80"},
		{name: "index past the static table", give: "be"},
		{name: "truncated integer", give: "ff"},
		{name: "truncated string", give: "4005 6162"},
		{name: "bad huffman padding", give: "4001 61 81 00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewHPACKWalker(4096).Walk(unhex(t, tt.give)); err == nil {
				t.Errorf("no error for %s", tt.give)
			}
		})
	}
}
