package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// module writes a module whose root package aliases a type of an internal
// package, as wiredin does, and returns its directory.
func module(t *testing.T, root, internal string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range map[string]string{
		"go.mod":            "module example.com/m\n\ngo 1.27\n",
		"m.go":              "package m\n\nimport \"example.com/m/internal/in\"\n\n" + root,
		"internal/in/in.go": "package in\n\n" + internal,
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const baseRoot = `type Spec = in.Spec
type Ext = in.Ext

func New(n int) *Spec { return &Spec{} }

var _ = in.Spec{}
`

const baseInternal = `type Spec struct {
	Suites []uint16
	hidden int
}

func (s *Spec) Validate() error { return nil }

type Ext interface{ ID() uint16 }
`

func TestSnapshotDiff(t *testing.T) {
	base, err := Snapshot(module(t, baseRoot, baseInternal))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name           string
		root, internal string
		breaking       bool
	}{
		{"unchanged", baseRoot, baseInternal, false},
		{"internal function added", baseRoot, baseInternal + "\nfunc helper() {}\n", false},
		{"exported field added", baseRoot, replace(baseInternal, "hidden int", "hidden int\n\tNoID   bool"), false},
		{"unexported field changed", baseRoot, replace(baseInternal, "hidden int", "hidden string"), false},
		{"field type changed", baseRoot, replace(baseInternal, "Suites []uint16", "Suites []uint32"), true},
		{"method removed", baseRoot, replace(baseInternal, "func (s *Spec) Validate() error { return nil }", ""), true},
		{"interface method added", baseRoot, replace(baseInternal, "ID() uint16 }", "ID() uint16; Len() int }"), true},
		{"function changed", replace(baseRoot, "New(n int)", "New(n int64)"), baseInternal, true},
		{"alias removed", replace(baseRoot, "type Ext = in.Ext\n", ""), baseInternal, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			now, err := Snapshot(module(t, c.root, c.internal))
			if err != nil {
				t.Fatal(err)
			}
			removed, added := Diff(base, now)
			if (len(removed) > 0) != c.breaking {
				t.Errorf("removed %q, added %q", removed, added)
			}
		})
	}
}

func TestSnapshotNamesAliasFields(t *testing.T) {
	lines, err := Snapshot(module(t, baseRoot, baseInternal))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"field Spec.Suites []uint16", "method *Spec.Validate() error"} {
		if !slices.Contains(lines, want) {
			t.Errorf("no %q in\n%q", want, lines)
		}
	}
}

func replace(s, old, new string) string {
	if strings.Count(s, old) != 1 {
		panic("replace: " + old)
	}
	return strings.Replace(s, old, new, 1)
}
