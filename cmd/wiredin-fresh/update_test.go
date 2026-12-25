package main

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin"
)

// repoFixture builds a temporary repository from the module's Chrome and
// Firefox presets. It fixes the versions they list and the capture index, so
// preset updates to the module do not reach these tests.
func repoFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range []struct {
		path     string
		versions []string
	}{
		{path: "presets/chrome/158.json", versions: []string{"158", "159"}},
		{path: "presets/firefox/161.json", versions: []string{"161"}},
	} {
		b, err := os.ReadFile(filepath.Join("../..", p.path))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, p.path), pinVersions(t, b, p.versions))
	}
	writeFile(t, filepath.Join(dir, "testdata/browsers/captures.json"), []byte(`[
	{"file": "chrome158.hex", "preset": "chrome-158", "host": "localhost"},
	{"file": "firefox161.hex", "preset": "firefox-161", "host": "localhost"}
]
`))
	return dir
}

// pinVersions replaces the browser versions preset lists and drops its
// captured builds.
func pinVersions(t *testing.T, preset []byte, versions []string) []byte {
	t.Helper()
	var f map[string]json.RawMessage
	if err := json.Unmarshal(preset, &f); err != nil {
		t.Fatal(err)
	}
	v, err := json.Marshal(versions)
	if err != nil {
		t.Fatal(err)
	}
	f["browser_versions"] = v
	delete(f, "captured")
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// pinned returns the preset called name. The tests start from the presets
// repoFixture copies, since the newest ones change with every new hello.
func pinned(t *testing.T, name string) wiredin.Profile {
	t.Helper()
	p, err := wiredin.Preset(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// hello renders p's first ClientHello as hex TLS records.
func hello(t *testing.T, p wiredin.Profile) string {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	c, err := wiredin.UClient(client, &tls.Config{ServerName: "localhost"}, p)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c.Handshake()
		client.Close()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(append(hdr, body...))
}

// capturesFixture writes n hellos from each profile and a version file.
func capturesFixture(t *testing.T, version string, n int, ps ...wiredin.Profile) string {
	t.Helper()
	dir := t.TempDir()
	k := 0
	for _, p := range ps {
		for range n {
			k++
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%03d.hex", k)), []byte(hello(t, p)+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func withSpec(p wiredin.Profile, edit func(*wiredin.ClientHelloSpec)) wiredin.Profile {
	base := p.Spec
	p.Spec = func() *wiredin.ClientHelloSpec {
		s := base()
		edit(s)
		return s
	}
	return p
}

func withoutSCT(s *wiredin.ClientHelloSpec) {
	s.Extensions = slices.DeleteFunc(s.Extensions, func(e wiredin.Extension) bool {
		_, ok := e.(*wiredin.SCTExtension)
		return ok
	})
}

func readFile(t *testing.T, path string) presetFile {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f presetFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestUpdateSameHello(t *testing.T) {
	repo := repoFixture(t)
	r, err := Update(repo, "chrome", capturesFixture(t, "160.0.7500.1", 20, pinned(t, "chrome-159")))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "added" || r.Subject != "chore(presets): Chrome 160 sends Chrome 159's hello" {
		t.Errorf("outcome %q subject %q", r.Outcome, r.Subject)
	}
	f := readFile(t, filepath.Join(repo, "presets/chrome/158.json"))
	if !slices.Equal(f.BrowserVersions, []string{"158", "159", "160"}) || !slices.Contains(f.Captured, "160.0.7500.1") {
		t.Errorf("versions %v captured %v", f.BrowserVersions, f.Captured)
	}
	if string(f.HTTP) != `"chrome"` {
		t.Errorf("http = %s, want the preset's own kept", f.HTTP)
	}
}

func TestUpdateNewHello(t *testing.T) {
	repo := repoFixture(t)
	caps := capturesFixture(t, "160.0.7500.1", 20, withSpec(pinned(t, "chrome-159"), withoutSCT))
	r, err := Update(repo, "chrome", caps)
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "new" || r.Subject != "feat(presets): Chrome 160" {
		t.Fatalf("outcome %q subject %q", r.Outcome, r.Subject)
	}
	if !strings.Contains(r.Summary, "pre_shared_key") {
		t.Errorf("summary does not say pre_shared_key was carried over:\n%s", r.Summary)
	}
	if again, err := Update(repo, "chrome", caps); err != nil || again.Outcome != "same" {
		t.Errorf("second update: %q, %v; the new preset does not render the captured hello", again.Outcome, err)
	}
	if !strings.Contains(r.Summary, "signed_certificate_timestamp") {
		t.Errorf("summary does not name the removed extension:\n%s", r.Summary)
	}
	f := readFile(t, filepath.Join(repo, "presets/chrome/160.json"))
	if f.Version != 3 || string(f.HTTP) != `"chrome"` || f.Name != "chrome" || !slices.Equal(f.BrowserVersions, []string{"160"}) || string(f.Stack) != `"boringssl"` {
		t.Errorf("new file %+v", f)
	}
	spec, err := wiredin.UnmarshalSpecJSON(f.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if !spec.ShuffleExtensions || slices.ContainsFunc(spec.Extensions, func(e wiredin.Extension) bool { _, ok := e.(*wiredin.SCTExtension); return ok }) {
		t.Error("new spec lost the shuffle or kept SCT")
	}
	for _, e := range spec.Extensions {
		if x, ok := e.(*wiredin.GREASEECHExtension); ok && !slices.Equal(x.PayloadLengths, []uint16{128, 160, 192, 224}) {
			t.Errorf("ECH lengths %v", x.PayloadLengths)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, "testdata/browsers/chrome160.hex")); err != nil {
		t.Error(err)
	}
	idx, _ := os.ReadFile(filepath.Join(repo, "testdata/browsers/captures.json"))
	if !strings.Contains(string(idx), `{"file":"chrome160.hex","preset":"chrome-160","host":"localhost"}`) {
		t.Errorf("captures.json:\n%s", idx)
	}
	var entries []map[string]string
	if err := json.Unmarshal(idx, &entries); err != nil {
		t.Fatal(err)
	}
	old := readFile(t, filepath.Join(repo, "presets/chrome/158.json"))
	if !slices.Equal(old.BrowserVersions, []string{"158", "159"}) {
		t.Errorf("old file changed: %v", old.BrowserVersions)
	}
}

func TestUpdateSplit(t *testing.T) {
	repo := repoFixture(t)
	r, err := Update(repo, "chrome", capturesFixture(t, "160.0.7500.1", 10, pinned(t, "chrome-159"), withSpec(pinned(t, "chrome-159"), withoutSCT)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "split" || r.Subject != "" || !strings.Contains(r.Summary, "10 of 20") {
		t.Errorf("outcome %q subject %q summary:\n%s", r.Outcome, r.Subject, r.Summary)
	}
	if _, err := os.Stat(filepath.Join(repo, "presets/chrome/160.json")); err == nil {
		t.Error("split wrote a preset")
	}
}

func TestUpdatePointReleaseConflict(t *testing.T) {
	repo := repoFixture(t)
	before, _ := os.ReadFile(filepath.Join(repo, "presets/chrome/158.json"))
	r, err := Update(repo, "chrome", capturesFixture(t, "159.0.9999.1", 20, withSpec(pinned(t, "chrome-159"), withoutSCT)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "conflict" || r.Subject != "" || !strings.Contains(r.Summary, "159") {
		t.Errorf("outcome %q subject %q summary:\n%s", r.Outcome, r.Subject, r.Summary)
	}
	after, _ := os.ReadFile(filepath.Join(repo, "presets/chrome/158.json"))
	if string(before) != string(after) {
		t.Error("a pinned file changed")
	}
	if _, err := os.Stat(filepath.Join(repo, "presets/chrome/159.json")); err == nil {
		t.Error("conflict wrote a preset")
	}
}

func TestUpdateKnownVersion(t *testing.T) {
	repo := repoFixture(t)
	r, err := Update(repo, "chrome", capturesFixture(t, "159.0.9999.1", 20, pinned(t, "chrome-159")))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "same" || r.Subject != "" {
		t.Errorf("outcome %q subject %q", r.Outcome, r.Subject)
	}
}

func TestUpdateECHLengths(t *testing.T) {
	repo := repoFixture(t)
	longer := withSpec(pinned(t, "chrome-159"), func(s *wiredin.ClientHelloSpec) {
		for _, e := range s.Extensions {
			if x, ok := e.(*wiredin.GREASEECHExtension); ok {
				x.PayloadLengths = []uint16{256}
			}
		}
	})
	r, err := Update(repo, "chrome", capturesFixture(t, "160.0.7500.1", 20, longer))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "added" || !strings.Contains(r.Summary, "256") {
		t.Errorf("outcome %q summary:\n%s", r.Outcome, r.Summary)
	}
}

func TestDeriveShuffle(t *testing.T) {
	for _, c := range []struct {
		p    wiredin.Profile
		want bool
	}{{pinned(t, "chrome-159"), true}, {pinned(t, "firefox-161"), false}} {
		d, err := derive(loadHellosT(t, capturesFixture(t, "1", 20, c.p)))
		if err != nil {
			t.Fatal(err)
		}
		if d.shuffle != c.want || d.groups != 1 {
			t.Errorf("%s: shuffle %v groups %d", c.p.Name, d.shuffle, d.groups)
		}
	}
}

func loadHellosT(t *testing.T, dir string) []*wiredin.ClientHelloSpec {
	t.Helper()
	hs, _, err := loadCaptures(dir)
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

func TestUpdateECHSuites(t *testing.T) {
	repo := repoFixture(t)
	chacha := withSpec(pinned(t, "firefox-161"), func(s *wiredin.ClientHelloSpec) {
		for _, e := range s.Extensions {
			if x, ok := e.(*wiredin.GREASEECHExtension); ok {
				x.CipherSuites = []wiredin.HPKESymmetricCipherSuite{{KDF: 1, AEAD: 2}}
			}
		}
	})
	r, err := Update(repo, "firefox", capturesFixture(t, "162.0", 10, pinned(t, "firefox-161"), chacha))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "added" || !strings.Contains(r.Summary, "AEAD 2") {
		t.Errorf("outcome %q summary:\n%s", r.Outcome, r.Summary)
	}
}

func TestUpdateDetailTitle(t *testing.T) {
	repo := repoFixture(t)
	dir := capturesFixture(t, "160.0.1.2", 20, pinned(t, "chrome-159"))
	if err := os.WriteFile(filepath.Join(dir, "detail.txt"), []byte("Chrome 160.0.1.2 on Linux\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Update(repo, "chrome", dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Summary, "### Chrome 160.0.1.2 on Linux\n\n") {
		t.Errorf("summary %q", r.Summary)
	}
}
