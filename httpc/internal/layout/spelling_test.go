package layout

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/0xConstant1/wiredin"
)

// TestSpellDotNet compares Spell with what real .NET wrote for the same headers. The files
// are the output of the lab client's spell command (conformance/lab/clients/dotnet).
func TestSpellDotNet(t *testing.T) {
	tests := []struct {
		file string
		how  wiredin.HeaderSpelling
	}{
		{file: "spelling-dotnet.jsonl", how: wiredin.SpellingDotNet},
		{file: "spelling-dotnet6.jsonl", how: wiredin.SpellingDotNet6},
	}
	dir := "testdata"
	if d := os.Getenv("WIREDIN_SPELLING_DIR"); d != "" {
		dir = d // more cases, such as mutated ones
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join(dir, tt.file))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			n := 0
			for sc := bufio.NewScanner(f); sc.Scan(); n++ {
				var c struct {
					Give [][2]string
					Want []string // null where .NET refuses a value
				}
				if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
					t.Fatal(err)
				}
				var give []wiredin.HeaderField
				for _, h := range c.Give {
					give = append(give, wiredin.HeaderField{Name: h[0], Value: h[1]})
				}
				got := Spell(tt.how, give)
				if c.Want == nil {
					if len(give) == 1 && (len(got) != 1 || got[0].Value != give[0].Value) {
						t.Errorf("%q: .NET refuses it, got %q, want it as given", c.Give, got)
					}
					continue
				}
				var lines []string
				for _, h := range got {
					lines = append(lines, h.Name+": "+h.Value)
				}
				if !slices.Equal(lines, c.Want) {
					t.Errorf("%q:\n got %q\nwant %q", c.Give, lines, c.Want)
				}
				if again := Spell(tt.how, got); !slices.Equal(again, got) {
					t.Errorf("%q: spelled again: %q, want %q", c.Give, again, got)
				}
			}
			if n == 0 {
				t.Error("no cases")
			}
		})
	}
}

func TestSpellKept(t *testing.T) {
	give := fields("accept", "a/b,c/d", "accept", "e/f")
	if got := Spell(wiredin.SpellingKept, give); !slices.Equal(got, give) {
		t.Errorf("got %q, want %q", got, give)
	}
}
