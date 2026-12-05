package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeA = `package tls

import "internal/godebug"

var _ = godebug.New

func f() {
	a()
	b()
}

// filler 1
// filler 2
// filler 3
// filler 4

func g() {
	c()
}
`

// syncFixture is a fake Go repo tagged go1.0 and a repo to sync into.
type syncFixture struct {
	t    *testing.T
	go_  *fakeGo
	repo *fakeGo
}

func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	g := newFakeGo(t)
	g.commit("Go|go@x", "crypto/tls: start", map[string]string{
		"src/crypto/tls/a.go":                  fakeA,
		"src/crypto/tls/bogo_shim_test.go":     "package tls\n",
		"src/crypto/tls/testdata/Client-TLSv1": "data\n",
	})
	g.git("tag", "go1.0")
	r := newFakeGo(t)
	r.git("config", "user.name", "U")
	r.git("config", "user.email", "u@x")
	r.commit("U|u@x", "build: start", map[string]string{
		"go.mod":               "module example.com/x\n\ngo 1.27\n",
		".gitattributes":       "internal/gotls/** -text\n",
		"upstream/imports.txt": "internal/godebug example.com/x/internal/shim/godebug\n",
		"upstream/exclude.txt": "bogo_*\n",
	})
	return &syncFixture{t, g, r}
}

func (s *syncFixture) read(p string) string {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.repo.dir, p))
	if err != nil {
		s.t.Fatal(err)
	}
	return string(b)
}

func (s *syncFixture) update(tag string) {
	s.t.Helper()
	if err := Update(s.repo.dir, s.go_.dir, tag); err != nil {
		s.t.Fatal(err)
	}
}

// ourHunk adds a marked, listed line to internal/gotls/a.go after a().
func (s *syncFixture) ourHunk() {
	s.t.Helper()
	a := strings.Replace(s.read("internal/gotls/a.go"), "\ta()\n", "\ta()\n\tx() // [wiredin]\n", 1)
	s.repo.commit("U|u@x", "feat: a hunk", map[string]string{
		"internal/gotls/a.go": a,
		"upstream/hunks.txt":  "a.go f\n",
	})
}

func TestUpdateFirstSync(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	want := strings.Replace(fakeA, `"internal/godebug"`, `"example.com/x/internal/shim/godebug"`, 1)
	if got := s.repo.git("show", "go-upstream:a.go"); got != strings.TrimSpace(want) {
		t.Fatalf("go-upstream a.go:\n%s", got)
	}
	if s.read("internal/gotls/a.go") != want || s.read("internal/gotls/testdata/Client-TLSv1") != "data\n" {
		t.Fatal("internal/gotls differs from the rewritten split")
	}
	if s.read("upstream/VERSION") != "go1.0\n" || !strings.Contains(s.read("go.mod"), "\ngo 1.0\n") {
		t.Fatalf("VERSION %q go.mod %q", s.read("upstream/VERSION"), s.read("go.mod"))
	}
	if !strings.HasPrefix(s.read("upstream/splits.txt"), "go1.0 ") {
		t.Fatalf("splits.txt %q", s.read("upstream/splits.txt"))
	}
	if ps, err := Check(s.repo.dir); err != nil || len(ps) != 0 {
		t.Fatalf("%v %v", ps, err)
	}
	if st := s.repo.git("status", "--porcelain"); st != "" {
		t.Fatalf("left changes:\n%s", st)
	}
}

func TestUpdateSecondSync(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	s.ourHunk()
	s.go_.commit("Go|go@x", "crypto/tls: change g", map[string]string{"src/crypto/tls/a.go": strings.Replace(fakeA, "\tc()\n", "\tc2()\n", 1)})
	s.go_.git("tag", "go1.1")
	s.update("go1.1")
	a := s.read("internal/gotls/a.go")
	if !strings.Contains(a, "\tx() // [wiredin]\n") || !strings.Contains(a, "\tc2()\n") {
		t.Fatalf("a.go:\n%s", a)
	}
	if n := s.repo.git("log", "--oneline", "--grep=^sync: go1", "go-upstream"); len(strings.Split(n, "\n")) != 2 {
		t.Fatalf("go-upstream sync commits:\n%s", n)
	}
	split := strings.Fields(strings.Split(s.read("upstream/splits.txt"), "\n")[1])[1]
	if _, err := git(s.repo.dir, "merge-base", "--is-ancestor", split, "go-upstream"); err != nil {
		t.Fatal("the go1.1 split is not in go-upstream's history")
	}
	if ps, err := Check(s.repo.dir); err != nil || len(ps) != 0 {
		t.Fatalf("%v %v", ps, err)
	}
}

func TestUpdateConflictStops(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	s.ourHunk()
	head := s.repo.git("rev-parse", "HEAD")
	s.go_.commit("Go|go@x", "crypto/tls: change a", map[string]string{"src/crypto/tls/a.go": strings.Replace(fakeA, "\ta()\n", "\ta2()\n", 1)})
	s.go_.git("tag", "go1.1")
	err := Update(s.repo.dir, s.go_.dir, "go1.1")
	if err == nil || !strings.Contains(err.Error(), "internal/gotls/a.go") || !strings.Contains(err.Error(), "update -continue") {
		t.Fatalf("got %v", err)
	}
	if s.repo.git("rev-parse", "HEAD") != head {
		t.Fatal("HEAD moved")
	}
	if _, err := os.Stat(filepath.Join(s.repo.dir, ".git", "wiredin-sync-state")); err != nil {
		t.Fatal("no state file")
	}
	if Continue(s.repo.dir) == nil {
		t.Fatal("Continue with conflicts left succeeded")
	}
	resolved := strings.Replace(strings.Replace(fakeA, "\ta()\n", "\ta2()\n\tx() // [wiredin]\n", 1), `"internal/godebug"`, `"example.com/x/internal/shim/godebug"`, 1)
	put(t, s.repo.dir, map[string]string{"internal/gotls/a.go": resolved})
	s.repo.git("add", "internal/gotls/a.go")
	if err := Continue(s.repo.dir); err != nil {
		t.Fatal(err)
	}
	if s.read("upstream/VERSION") != "go1.1\n" || s.repo.git("status", "--porcelain") != "" {
		t.Fatal("Continue did not finish the sync")
	}
	if _, err := os.Stat(filepath.Join(s.repo.dir, ".git", "wiredin-sync-state")); err == nil {
		t.Fatal("state file left")
	}
}

func TestUpdateExclude(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	if got := s.repo.git("ls-tree", "-r", "--name-only", "go-upstream"); strings.Contains(got, "bogo_") {
		t.Fatalf("go-upstream has:\n%s", got)
	}
}

func TestUpdateIdempotent(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	head := s.repo.git("rev-parse", "HEAD")
	s.update("go1.0")
	if s.repo.git("rev-parse", "HEAD") != head {
		t.Fatal("a repeated update made commits")
	}
}

func TestUpdateRulesChanged(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	s.repo.commit("U|u@x", "build: mirror bogo", map[string]string{"upstream/exclude.txt": "# none\n"})
	s.update("go1.0")
	if s.read("internal/gotls/bogo_shim_test.go") != "package tls\n" {
		t.Fatal("the new exclusion rules were not applied")
	}
	if ps, err := Check(s.repo.dir); err != nil || len(ps) != 0 {
		t.Fatalf("%v %v", ps, err)
	}
}

// TestCheckAgainstMergedUpstream: a go-upstream that moved ahead (a sync
// proposed but not merged) does not make the merged mirror fail check.
func TestCheckAgainstMergedUpstream(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	s.go_.commit("Go|go@x", "crypto/tls: change g", map[string]string{"src/crypto/tls/a.go": strings.Replace(fakeA, "\tc()\n", "\tc2()\n", 1)})
	s.go_.git("tag", "go1.1")
	split, err := splitFor(s.repo.dir, s.go_.dir, "go1.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := buildUpstream(s.repo.dir, split, "go1.1"); err != nil {
		t.Fatal(err)
	}
	if ps, err := Check(s.repo.dir); err != nil || len(ps) != 0 {
		t.Fatalf("%v %v", ps, err)
	}
}

// TestUpdateRetryAfterFailure: a sync that stops on a new unmapped import
// can be rerun once the mapping is committed.
func TestUpdateRetryAfterFailure(t *testing.T) {
	s := newSyncFixture(t)
	s.update("go1.0")
	s.go_.commit("Go|go@x", "crypto/tls: new import", map[string]string{"src/crypto/tls/n.go": "package tls\n\nimport _ \"internal/newthing\"\n"})
	s.go_.git("tag", "go1.1")
	if err := Update(s.repo.dir, s.go_.dir, "go1.1"); err == nil || !strings.Contains(err.Error(), "internal/newthing") {
		t.Fatalf("got %v", err)
	}
	put(t, s.repo.dir, map[string]string{"upstream/imports.txt": "internal/godebug example.com/x/internal/shim/godebug\ninternal/newthing example.com/x/internal/shim/newthing\n"})
	s.repo.git("commit", "-qm", "build: map newthing", "--", "upstream/imports.txt")
	s.update("go1.1")
	if !strings.Contains(s.read("internal/gotls/n.go"), "example.com/x/internal/shim/newthing") {
		t.Fatal("not synced")
	}
}
