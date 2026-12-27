package ws

import "testing"

// The examples of RFC 7692 7.2.3, and what 7.2.1 allows after a block with BFINAL.
func TestInflateRFC7692(t *testing.T) {
	const hello = "\xf2\x48\xcd\xc9\xc9\x07\x00"
	tests := []struct {
		name string
		give []string
		want []string
	}{
		{"one block", []string{hello}, []string{"Hello"}},
		{"sharing the window", []string{hello, "\xf2\x00\x11\x00\x00"}, []string{"Hello", "Hello"}},
		{"no compression", []string{"\x00\x05\x00\xfa\xff\x48\x65\x6c\x6c\x6f\x00"}, []string{"Hello"}},
		{"BFINAL", []string{"\xf3\x48\xcd\xc9\xc9\x07\x00\x00"}, []string{"Hello"}},
		{"two blocks", []string{"\xf2\x48\x05\x00\x00\x00\xff\xff\xca\xc9\xc9\x07\x00"}, []string{"Hello"}},
		{"a block after BFINAL", []string{"\xf3\x48\xcd\xc9\xc9\x07\x00" + hello}, []string{"HelloHello"}},
		{"BFINAL ends it", []string{"\xf3\x48\xcd\xc9\xc9\x07\x00"}, []string{"Hello"}},
		{"empty", []string{"\x00"}, []string{""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := decompressor{d: &Deflate{ClientWindow: _window}}
			for i, p := range tt.give {
				got, err := d.message([]byte(p), 0)
				if err != nil || string(got) != tt.want[i] {
					t.Fatalf("message %d = %q, %v; want %q", i, got, err, tt.want[i])
				}
			}
		})
	}
}
