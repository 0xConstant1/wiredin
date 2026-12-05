package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGo is a temp repo with a src/crypto/tls directory and a helper to
// commit files into it.
type fakeGo struct {
	t   *testing.T
	dir string
}

func newFakeGo(t *testing.T) *fakeGo {
	t.Helper()
	f := &fakeGo{t, t.TempDir()}
	f.git("init", "-q", "-b", "master")
	f.git("config", "core.autocrlf", "false")
	return f
}

func (f *fakeGo) git(args ...string) string {
	f.t.Helper()
	out, err := git(f.dir, args...)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// commit writes files (path → content, "" deletes) and commits them as who.
func (f *fakeGo) commit(who, msg string, files map[string]string) string {
	f.t.Helper()
	for p, c := range files {
		full := filepath.Join(f.dir, p)
		if c == "" {
			os.Remove(full)
			continue
		}
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	f.git("add", "-A")
	name, email, _ := strings.Cut(who, "|")
	cmd := exec.Command("git", "-c", "user.name="+name, "-c", "user.email="+email, "commit", "-q", "--allow-empty", "-m", msg)
	cmd.Dir = f.dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE=1700000000 +0130", "GIT_COMMITTER_DATE=1700000100 -0700")
	if out, err := cmd.CombinedOutput(); err != nil {
		f.t.Fatalf("commit: %v\n%s", err, out)
	}
	return f.git("rev-parse", "HEAD")
}

func TestSplitMissingClone(t *testing.T) {
	dir := t.TempDir()
	_, err := Split(dir, "go1.27.1")
	if err == nil || !strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "git clone --no-checkout https://go.googlesource.com/go") {
		t.Fatalf("got %v", err)
	}
}

func TestSplitSmallRepo(t *testing.T) {
	f := newFakeGo(t)
	f.commit("A|a@x", "first", map[string]string{"src/crypto/tls/a.go": "package tls\n"})
	f.commit("A|a@x", "elsewhere", map[string]string{"src/net/b.go": "package net\n"})
	f.commit("A|a@x", "second", map[string]string{"src/crypto/tls/a.go": "package tls\n\nvar x int\n"})
	f.git("tag", "go1.0")
	c, err := Split(f.dir, "go1.0")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.git("ls-tree", "--name-only", c); got != "a.go" {
		t.Fatalf("tree: %q", got)
	}
	if n := f.git("rev-list", "--count", c); n != "2" {
		t.Fatalf("%s commits", n)
	}
}

// TestSplitMatchesGitSubtree checks the split is commit-for-commit what
// `git subtree split` makes, on a history with merges, a directory move and
// author names git trims.
func TestSplitMatchesGitSubtree(t *testing.T) {
	if out, _ := exec.Command("git", "subtree", "-h").CombinedOutput(); !strings.Contains(string(out), "git subtree split") {
		t.Skip("git subtree is not installed")
	}
	f := newFakeGo(t)
	f.commit("Old|o@x", "before the move", map[string]string{"src/pkg/crypto/tls/a.go": "package tls\n"})
	f.commit("Old|o@x", "move", map[string]string{"src/pkg/crypto/tls/a.go": "", "src/crypto/tls/a.go": "package tls\n"})
	f.commit(" Spaced Name. |s@x", "ünïcode subject\n\nbody line\n\n", map[string]string{"src/crypto/tls/a.go": "package tls\n// 1\n"})
	f.git("checkout", "-q", "-b", "dev")
	f.commit("Dev|d@x", "dev change", map[string]string{"src/crypto/tls/b.go": "package tls\n"})
	f.commit("Dev|d@x", "dev elsewhere", map[string]string{"src/net/n.go": "package net\n"})
	f.git("checkout", "-q", "master")
	f.commit("Main|m@x", "main elsewhere", map[string]string{"README": "x\n"})
	f.git("-c", "user.name=M", "-c", "user.email=m@x", "merge", "-q", "--no-ff", "-m", "merge dev", "dev")
	f.git("checkout", "-q", "-b", "side")
	f.commit("Side|s@x", "side elsewhere", map[string]string{"src/os/o.go": "package os\n"})
	f.git("checkout", "-q", "master")
	f.commit("Main|m@x", "tls again", map[string]string{"src/crypto/tls/a.go": "package tls\n// 2\n"})
	f.git("-c", "user.name=M", "-c", "user.email=m@x", "merge", "-q", "--no-ff", "-m", "merge side", "side")
	f.git("tag", "go1.1")
	want := f.git("subtree", "split", "--prefix=src/crypto/tls", "go1.1")
	got, err := Split(f.dir, "go1.1")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("split %s, git subtree %s\nours:\n%s\ntheirs:\n%s", got, want,
			f.git("log", "--format=raw", got), f.git("log", "--format=raw", want))
	}
}

func TestSplitMatchesV1(t *testing.T) {
	if os.Getenv("WIREDIN_SYNC_NETWORK") != "1" {
		t.Skip("set WIREDIN_SYNC_NETWORK=1 to split the real Go clone")
	}
	got, err := Split(goDir(), "go1.27.1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "070f3361f63b250eaaa9e671fcb9ec429c0dbecd" {
		t.Fatalf("got %s", got)
	}
}
