package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const checkBase = "package tls\n\nfunc f() {\n\ta()\n\tb()\n}\n\nfunc g() {}\n"

// mirrorRepo makes a repo whose go-upstream branch has files at its root,
// then leaves an empty working tree on main for the test to fill.
func mirrorRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	f := newFakeGo(t)
	f.git("checkout", "-q", "-b", "go-upstream")
	f.commit("G|g@x", "sync", files)
	f.git("checkout", "-q", "--orphan", "main")
	f.git("rm", "-rq", "--cached", ".")
	for p := range files {
		os.Remove(filepath.Join(f.dir, p))
	}
	return f.dir
}

func put(t *testing.T, repo string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(repo, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func check(t *testing.T, repo string) []Problem {
	t.Helper()
	ps, err := Check(repo)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestCheckClean(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase, "testdata/x": "data\n"})
	put(t, repo, map[string]string{"internal/gotls/a.go": checkBase, "internal/gotls/testdata/x": "data\n"})
	if ps := check(t, repo); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
}

func TestCheckMarkedListed(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{
		"internal/gotls/a.go": strings.Replace(checkBase, "\ta()\n", "\ta()\n\tx() // [wiredin]\n", 1),
		"upstream/hunks.txt":  "# file func\na.go f\n",
	})
	if ps := check(t, repo); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
}

func TestCheckUnmarked(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{
		"internal/gotls/a.go": strings.Replace(checkBase, "\ta()\n", "\ta()\n\tx()\n", 1),
		"upstream/hunks.txt":  "a.go f\n",
	})
	ps := check(t, repo)
	if len(ps) != 1 || !strings.Contains(ps[0].Msg, "[wiredin]") || ps[0].Line != 5 || ps[0].File != "internal/gotls/a.go" {
		t.Fatalf("%v", ps)
	}
}

func TestCheckUnlisted(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{"internal/gotls/a.go": strings.Replace(checkBase, "\ta()\n", "\ta()\n\tx() // [wiredin]\n", 1)})
	ps := check(t, repo)
	if len(ps) != 1 || !strings.Contains(ps[0].Msg, "a.go f") {
		t.Fatalf("%v", ps)
	}
}

func TestCheckPureDeletion(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{
		"internal/gotls/a.go": strings.Replace(checkBase, "\tb()\n", "", 1),
		"upstream/hunks.txt":  "a.go f\n",
	})
	if ps := check(t, repo); len(ps) != 1 {
		t.Fatalf("%v", ps)
	}
}

func TestCheckBudget(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{
		"internal/gotls/a.go": strings.Replace(checkBase, "\ta()\n", "\ta()\n"+strings.Repeat("\tx() // [wiredin]\n", hunkBudget+1), 1),
		"upstream/hunks.txt":  "a.go f\n",
	})
	ps := check(t, repo)
	if len(ps) != 1 || !strings.Contains(ps[0].Msg, "the budget is") {
		t.Fatalf("%v", ps)
	}
}

func TestCheckIgnoresOurFiles(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{
		"internal/gotls/a.go":         checkBase,
		"internal/gotls/u_x.go":       "package tls\n",
		"internal/gotls/testdata/u1":  "ours\n",
		"internal/gotls/testdata/u/y": "ours\n",
	})
	if ps := check(t, repo); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
}

func TestCheckMissingAndExtra(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase, "b.go": "package tls\n"})
	put(t, repo, map[string]string{"internal/gotls/a.go": checkBase, "internal/gotls/c.go": "package tls\n"})
	ps := check(t, repo)
	if len(ps) != 2 || !strings.Contains(ps[0].File+ps[1].File, "b.go") || !strings.Contains(ps[0].File+ps[1].File, "c.go") {
		t.Fatalf("%v", ps)
	}
}

func TestCheckCRLFWorktree(t *testing.T) {
	repo := mirrorRepo(t, map[string]string{"a.go": checkBase})
	put(t, repo, map[string]string{"internal/gotls/a.go": strings.ReplaceAll(checkBase, "\n", "\r\n")})
	if ps := check(t, repo); len(ps) != 0 {
		t.Fatalf("%v", ps)
	}
}
