package wiredin

import (
	"io/fs"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// newestVersion returns the highest version pinned for browser. Tests ask for
// it instead of naming one, as preset updates add versions on their own.
func newestVersion(browser string) string {
	return slices.MaxFunc(PresetVersions(browser), compareVersions)
}

func TestPresetLookup(t *testing.T) {
	for _, c := range []struct{ name, browser, version string }{
		{"chrome", "chrome", newestVersion("chrome")},
		{"chrome-158", "chrome", "158"},
		{"chrome-159", "chrome", "159"},
		{"chrome-quic", "chrome-quic", newestVersion("chrome-quic")},
		{"chrome-quic-158", "chrome-quic", "158"},
		{"edge-158", "edge", "158"},
		{"firefox", "firefox", newestVersion("firefox")},
		{"firefox-161", "firefox", "161"},
		{"safari-26", "safari", "26"},
		{"android-16", "android", "16"},
	} {
		p, err := Preset(c.name)
		if err != nil {
			t.Errorf("Preset(%q): %v", c.name, err)
			continue
		}
		if p.Name != c.browser || p.Version != c.version || p.Spec() == nil {
			t.Errorf("Preset(%q) = %s %s", c.name, p.Name, p.Version)
		}
	}
	a, _ := Preset("chrome-158")
	b, _ := Preset("chrome-159")
	if !reflect.DeepEqual(a.Spec(), b.Spec()) || !reflect.DeepEqual(a.Stack, b.Stack) {
		t.Error("chrome-158 and chrome-159 differ, but share one capture")
	}
	for _, name := range []string{"chrome-999", "Chrome", "chrome-", "", "-158", "opera", "chrome-quic-"} {
		if _, err := Preset(name); err == nil {
			t.Errorf("Preset(%q) succeeded", name)
		}
	}
}

func TestPresetFunctionsAreNewest(t *testing.T) {
	for name, p := range map[string]Profile{"chrome": Chrome(), "edge": Edge(), "firefox": Firefox(), "chrome-quic": ChromeQUIC(), "safari": Safari(), "android": Android()} {
		want, err := Preset(name)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name != name || p.Version != want.Version || !reflect.DeepEqual(p.Spec(), want.Spec()) {
			t.Errorf("%s() is %s %s, want the newest", name, p.Name, p.Version)
		}
	}
}

func TestPresetVersionsOrder(t *testing.T) {
	got := PresetVersions("chrome")
	if len(got) < 2 || !slices.Equal(got[:2], []string{"158", "159"}) || !slices.IsSortedFunc(got, compareVersions) {
		t.Errorf("chrome versions %v", got)
	}
	if got := PresetVersions("opera"); got != nil {
		t.Errorf("opera versions %v", got)
	}
	vs := []string{"26.1", "10", "9", "26"}
	slices.SortFunc(vs, compareVersions)
	if !slices.Equal(vs, []string{"9", "10", "26", "26.1"}) {
		t.Errorf("sorted %v", vs)
	}
}

func TestPresetFilesValid(t *testing.T) {
	seen := map[string]bool{}
	err := fs.WalkDir(presetFS, "presets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := presetFS.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := unmarshalProfileFile(b)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		if f.stackRef == "" {
			t.Errorf("%s: stack is not named", p)
		}
		browser := path.Base(path.Dir(p))
		if f.name != browser || len(f.versions) == 0 || strings.TrimSuffix(path.Base(p), ".json") != slices.MinFunc(f.versions, compareVersions) {
			t.Errorf("%s: name %q versions %v", p, f.name, f.versions)
		}
		for _, v := range f.versions {
			if seen[browser+"-"+v] {
				t.Errorf("%s: version %s is in two files", p, v)
			}
			seen[browser+"-"+v] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
