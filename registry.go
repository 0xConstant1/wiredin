package wiredin

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
)

//go:embed presets
var presetFS embed.FS

// presetFiles maps each browser to its preset files.
var presetFiles = sync.OnceValue(func() map[string][]profileFile {
	out := map[string][]profileFile{}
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
			return fmt.Errorf("%s: %w", p, err)
		}
		browser := path.Base(path.Dir(p))
		out[browser] = append(out[browser], f)
		return nil
	})
	if err != nil {
		panic("wiredin: embedded presets: " + err.Error())
	}
	return out
})

// Preset returns a browser's preset by name: "chrome" is the newest Chrome
// captured, "chrome-158" is Chrome 158's. A pinned version sends the same
// hello in every wiredin release.
func Preset(name string) (Profile, error) {
	files := presetFiles()
	if fs, ok := files[name]; ok {
		newest := fs[0]
		for _, f := range fs[1:] {
			if compareVersions(f.newest(), newest.newest()) > 0 {
				newest = f
			}
		}
		return newest.profile(""), nil
	}
	if i := strings.LastIndexByte(name, '-'); i > 0 && i < len(name)-1 {
		browser, version := name[:i], name[i+1:]
		for _, f := range files[browser] {
			if slices.Contains(f.versions, version) {
				return f.profile(version), nil
			}
		}
	}
	return Profile{}, fmt.Errorf("wiredin: no preset %q", name)
}

// PresetVersions returns the versions of a browser that can be pinned with
// Preset, oldest first.
func PresetVersions(browser string) []string {
	var out []string
	for _, f := range presetFiles()[browser] {
		out = append(out, f.versions...)
	}
	slices.SortFunc(out, compareVersions)
	return out
}

func mustPreset(name string) Profile {
	p, err := Preset(name)
	if err != nil {
		panic(err)
	}
	return p
}
