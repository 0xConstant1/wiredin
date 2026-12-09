package wiredin

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/presets-golden")

// TestPresetsGolden pins every preset file's spec and stack, so that a
// pinned version keeps sending what it sent. A new preset file needs its
// snapshot written with -update-golden.
func TestPresetsGolden(t *testing.T) {
	for browser, files := range presetFiles() {
		for _, f := range files {
			oldest := slices.MinFunc(f.versions, compareVersions)
			got := goldenPreset(t, f.profile(oldest))
			path := "testdata/presets-golden/" + browser + "-" + oldest + ".json"
			if *updateGolden {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("%v; run go test -run TestPresetsGolden -update-golden", err)
				continue
			}
			if !bytes.Equal(got, bytes.ReplaceAll(want, []byte("\r"), nil)) {
				t.Errorf("%s-%s differs from %s:\n%s", browser, oldest, path, got)
			}
		}
	}
}

func goldenPreset(t *testing.T, p Profile) []byte {
	t.Helper()
	s := p.Spec()
	if s.ShuffleExtensions {
		s.Extensions = sortShuffled(s.Extensions)
	}
	spec, err := MarshalSpecJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(struct {
		Spec  json.RawMessage
		Stack Stack
	}{spec, p.Stack}, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// sortShuffled orders the extensions Chrome shuffles by ID, leaving GREASE,
// padding and pre_shared_key where they are.
func sortShuffled(exts []Extension) []Extension {
	var idx []int
	var movable []Extension
	for i, e := range exts {
		switch e.(type) {
		case *GREASEExtension, *PaddingExtension, *PreSharedKeyExtension:
		default:
			idx = append(idx, i)
			movable = append(movable, e)
		}
	}
	movable = sortedByID(movable)
	out := append([]Extension(nil), exts...)
	for k, i := range idx {
		out[i] = movable[k]
	}
	return out
}
