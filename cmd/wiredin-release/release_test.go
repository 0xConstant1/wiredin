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
		"Corrected pins: `chrome-158`, `chrome-159`.",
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

// TestRenderHellos checks that every preset renders at HEAD, the same way
// twice, so that only a real change marks a pin corrected.
func TestRenderHellos(t *testing.T) {
	_, _, files, err := presetsAt("../..", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	var pins []string
	for pin := range files {
		pins = append(pins, pin)
	}
	first, err := renderHellos("../..", "HEAD", pins)
	if err != nil {
		t.Fatal(err)
	}
	again, err := renderHellos("../..", "HEAD", pins)
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range pins {
		if first[pin] == "" || first[pin] != again[pin] {
			t.Errorf("%s renders %d then %d bytes, differently", pin, len(first[pin]), len(again[pin]))
		}
	}
}
