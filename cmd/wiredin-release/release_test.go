package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNext(t *testing.T) {
	for _, c := range []struct {
		last     string
		subjects []string
		want     string
	}{
		{"v0.4.0", []string{"fix: a", "chore(presets): Chrome 160 sends Chrome 159's hello"}, "v0.4.1"},
		{"v0.4.1", []string{"fix: a", "feat(presets): Chrome 160"}, "v0.5.0"},
		{"v0.4.1", []string{"refactor!: drop X"}, "v0.5.0"},
		{"v0.9.3", []string{"docs: a"}, "v0.9.4"},
		{"v1.2.3", []string{"feat: a"}, "v1.3.0"},
		{"v0.4.0", nil, ""},
	} {
		got, err := Next(c.last, c.subjects)
		if err != nil || got != c.want {
			t.Errorf("Next(%s, %q) = %q, %v; want %q", c.last, c.subjects, got, err, c.want)
		}
	}
	if _, err := Next("0.4", []string{"fix: a"}); err == nil {
		t.Error("Next accepted a malformed tag")
	}
}

func TestPresetsOnly(t *testing.T) {
	for _, c := range []struct {
		subjects []string
		want     bool
	}{
		{[]string{"feat(presets): Chrome 160", "chore(presets): Firefox 162 sends Firefox 161's hello"}, true},
		{[]string{"feat(presets): Chrome 160", "fix: a"}, false},
		{nil, false},
	} {
		if got := PresetsOnly(c.subjects); got != c.want {
			t.Errorf("PresetsOnly(%q) = %v", c.subjects, got)
		}
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func write(t *testing.T, dir, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, filepath.Dir(path)), 0o755)
	if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func preset(name string, versions ...string) string {
	return `{"version":2,"name":"` + name + `","browser_versions":["` + strings.Join(versions, `","`) + `"],"spec":{},"stack":"boringssl"}`
}

func TestNotes(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, "presets/chrome/158.json", preset("chrome", "158", "159"))
	write(t, dir, "presets/firefox/161.json", preset("firefox", "161"))
	write(t, dir, ".github/apibreaks.txt", "# comment\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "feat: start")
	git(t, dir, "tag", "v0.4.0")
	write(t, dir, "presets/chrome/160.json", preset("chrome", "160"))
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "feat(presets): Chrome 160")
	write(t, dir, "presets/firefox/161.json", preset("firefox", "161", "162"))
	git(t, dir, "commit", "-q", "-am", "chore(presets): Firefox 162 sends Firefox 161's hello")
	write(t, dir, "presets/chrome/158.json", strings.Replace(preset("chrome", "158", "159"), "boringssl", "nss", 1))
	git(t, dir, "commit", "-q", "-am", "fix(presets): correct Chrome 158")
	write(t, dir, ".github/apibreaks.txt", "# comment\nfield Spec.Gone int\n")
	git(t, dir, "commit", "-q", "-am", "fix: remove Gone")
	got, err := Notes(dir, "v0.4.0", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Features\n\n- presets: Chrome 160\n",
		"## Fixes\n\n- presets: correct Chrome 158\n- remove Gone\n",
		"| Chrome | 159 | 160 | 160 |",
		"| Firefox | 161 | 162 | 162 |",
		"Not compared, as v0.4.0 has no snapshot of their hello: `chrome-158`, `chrome-159`, `firefox-161`.",
		"## Breaking changes\n\n- field Spec.Gone int\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("notes lack %q:\n%s", want, got)
		}
	}
	subjects, err := Subjects(dir, "v0.4.0", "HEAD")
	if err != nil || len(subjects) != 4 {
		t.Errorf("subjects %q, %v", subjects, err)
	}
}

func snapshot(hello string) string {
	return `{"Spec": {}, "Hello": {"h": "` + hello + `"}, "Stack": {}}`
}

// TestNotesSnapshots checks that a pin is corrected when the hello its
// snapshot records changes, not when only its preset file does, and that a
// pin without snapshots is not compared.
func TestNotesSnapshots(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, "presets/chrome/158.json", preset("chrome", "158", "159"))
	write(t, dir, "testdata/presets-golden/chrome-158.json", snapshot("a"))
	write(t, dir, "presets/firefox/161.json", preset("firefox", "161"))
	write(t, dir, "testdata/presets-golden/firefox-161.json", snapshot("b"))
	write(t, dir, "presets/safari/26.json", preset("safari", "26"))
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "feat: start")
	git(t, dir, "tag", "v0.4.0")
	// The code changes Chrome's hello; Firefox's file changes, its hello does
	// not; Safari, without snapshots, changes its file.
	write(t, dir, "testdata/presets-golden/chrome-158.json", snapshot("a2"))
	write(t, dir, "presets/firefox/161.json", strings.Replace(preset("firefox", "161"), `"spec":{}`, `"spec":{"x":1}`, 1))
	write(t, dir, "presets/safari/26.json", strings.Replace(preset("safari", "26"), "boringssl", "nss", 1))
	git(t, dir, "commit", "-q", "-am", "fix: a")
	got, err := Notes(dir, "v0.4.0", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Corrected pins: `chrome-158`, `chrome-159`. ",
		"Not compared, as v0.4.0 has no snapshot of their hello: `safari-26`.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("notes lack %q:\n%s", want, got)
		}
	}
}

func TestHelloAndStackIgnoresZeroFields(t *testing.T) {
	old := `{"Hello": {"h": 1}, "Stack": {"A": 1, "W": {"X": false}}}`
	now := `{"Hello": {"h": 1}, "Stack": {"A": 1, "B": 0, "C": false, "D": null, "W": {"X": false, "Y": 0}}}`
	if a, b := helloAndStack(old), helloAndStack(now); a != b {
		t.Errorf("zero fields changed the snapshot: %s vs %s", a, b)
	}
	set := `{"Hello": {"h": 1}, "Stack": {"A": 1, "B": 771}}`
	if helloAndStack(old) == helloAndStack(set) {
		t.Error("a field set to non-zero left the snapshot alone")
	}
}
