package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/0xConstant1/wiredin"
)

// presetFile is a file under presets/, in profile JSON.
type presetFile struct {
	Version         int             `json:"version"`
	Name            string          `json:"name"`
	BrowserVersions []string        `json:"browser_versions,omitempty"`
	Captured        []string        `json:"captured,omitempty"`
	Spec            json.RawMessage `json:"spec"`
	Stack           json.RawMessage `json:"stack"`
	HTTP            json.RawMessage `json:"http,omitempty"`
}

// Result is what Update did.
type Result struct {
	Outcome string // same, added, new, conflict, split
	Subject string // the commit subject, if files changed
	Summary string // markdown for the pull request
}

var displayNames = map[string]string{"chrome": "Chrome", "edge": "Edge", "firefox": "Firefox", "safari": "Safari"}

// Update compares the hellos captured in dir with browser's presets in repo
// and adds the version to a preset, writes a new preset, or reports.
func Update(repo, browser, dir string) (Result, error) {
	hellos, full, err := loadCaptures(dir)
	if err != nil {
		return Result{}, err
	}
	files, err := loadPresets(repo, browser)
	if err != nil {
		return Result{}, err
	}
	name := displayNames[browser]
	if name == "" {
		name = browser
	}
	major := strings.SplitN(full, ".", 2)[0]
	title := fmt.Sprintf("### %s %s\n\n", name, full)
	if d, err := os.ReadFile(filepath.Join(dir, "detail.txt")); err == nil {
		title = fmt.Sprintf("### %s\n\n", strings.TrimSpace(string(d)))
	}
	d, err := derive(hellos)
	if err != nil {
		return Result{}, err
	}
	if d.groups > 1 {
		return Result{Outcome: "split", Summary: title + fmt.Sprintf("The %d captures disagree (%s), so no preset changed: a rollout may be in progress.\n", len(hellos), d.counts)}, nil
	}
	got, err := canonical(d.spec)
	if err != nil {
		return Result{}, err
	}
	newest := files[0]
	for _, f := range files {
		if compareVersions(newestOf(f.file.BrowserVersions), newestOf(newest.file.BrowserVersions)) > 0 {
			newest = f
		}
		if !slices.Contains(f.file.BrowserVersions, major) {
			continue
		}
		want, err := comparable(f.file)
		if err != nil {
			return Result{}, err
		}
		if want == got {
			r := Result{Outcome: "same"}
			if note := d.echNote(f.file); note != "" {
				r.Summary = title + fmt.Sprintf("%s %s is pinned and sends the same hello.\n%s", name, major, note)
			}
			return r, nil
		}
		return Result{Outcome: "conflict", Summary: title + fmt.Sprintf("%s %s is pinned, but %s sends a different hello. No preset changed; decide by hand.\n\n%s", name, major, full, diffSpecs(want, got))}, nil
	}
	want, err := comparable(newest.file)
	if err != nil {
		return Result{}, err
	}
	echNote := d.echNote(newest.file)
	if want == got {
		newest.file.BrowserVersions = append(newest.file.BrowserVersions, major)
		newest.file.Captured = append(newest.file.Captured, full)
		if err := writeJSON(newest.path, newest.file); err != nil {
			return Result{}, err
		}
		prev := newestOf(newest.file.BrowserVersions[:len(newest.file.BrowserVersions)-1])
		return Result{
			Outcome: "added",
			Subject: fmt.Sprintf("chore(presets): %s %s sends %s %s's hello", name, major, name, prev),
			Summary: title + fmt.Sprintf("Same hello as %s %s: `%s-%s` now pins it too.\n%s", name, prev, browser, major, echNote),
		}, nil
	}
	spec, carried, err := d.newSpec(newest.file)
	if err != nil {
		return Result{}, err
	}
	specJSON, err := wiredin.MarshalSpecJSON(spec)
	if err != nil {
		return Result{}, err
	}
	f := presetFile{
		Version: newest.file.Version, Name: browser, BrowserVersions: []string{major}, Captured: []string{full},
		Spec: specJSON, Stack: newest.file.Stack, HTTP: newest.file.HTTP,
	}
	path := filepath.Join(repo, "presets", browser, major+".json")
	if err := writeJSON(path, f); err != nil {
		return Result{}, err
	}
	first, err := filepath.Glob(filepath.Join(dir, "*.hex"))
	if err != nil {
		return Result{}, err
	}
	slices.Sort(first)
	capture, err := saveCapture(repo, browser, major, first[0])
	if err != nil {
		return Result{}, err
	}
	if err := addCaptureEntry(repo, capture, browser+"-"+major); err != nil {
		return Result{}, err
	}
	summary := title + fmt.Sprintf("New hello: `%s()` now sends %s %s; `%s-%s` and older stay pinned.\n\n%s%s", name, name, major, browser, newestOf(newest.file.BrowserVersions), diffSpecs(want, got), echNote)
	if len(carried) > 0 {
		summary += fmt.Sprintf("\nCarried over from %s %s (not in a first hello): %s.\n", name, newestOf(newest.file.BrowserVersions), strings.Join(carried, ", "))
	}
	return Result{Outcome: "new", Subject: fmt.Sprintf("feat(presets): %s %s", name, major), Summary: summary}, nil
}

type located struct {
	path string
	file presetFile
}

func loadPresets(repo, browser string) ([]located, error) {
	paths, err := filepath.Glob(filepath.Join(repo, "presets", browser, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no presets for %q in %s", browser, repo)
	}
	var out []located
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var f presetFile
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, located{p, f})
	}
	return out, nil
}

// loadCaptures reads every *.hex file in dir as TLS records holding a
// ClientHello, and the browser's full version from version.txt.
func loadCaptures(dir string) ([]*wiredin.ClientHelloSpec, string, error) {
	v, err := os.ReadFile(filepath.Join(dir, "version.txt"))
	if err != nil {
		return nil, "", err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.hex"))
	if err != nil {
		return nil, "", err
	}
	slices.Sort(paths)
	var out []*wiredin.ClientHelloSpec
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, "", err
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", p, err)
		}
		msg, err := handshakeMessage(raw)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", p, err)
		}
		s, err := wiredin.ParseClientHello(msg)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("no captures in %s", dir)
	}
	return out, strings.TrimSpace(string(v)), nil
}

// handshakeMessage joins the ClientHello's TLS records; a capture that is a
// bare handshake message is returned as it is.
func handshakeMessage(raw []byte) ([]byte, error) {
	var msg []byte
	if len(raw) > 0 && raw[0] == 1 {
		msg, raw = raw, nil
	}
	for len(raw) >= 5 && raw[0] == 0x16 {
		n := int(raw[3])<<8 | int(raw[4])
		if len(raw) < 5+n {
			return nil, errors.New("truncated record")
		}
		msg, raw = append(msg, raw[5:5+n]...), raw[5+n:]
	}
	if len(msg) < 4 || len(msg) < 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
		return nil, errors.New("no whole ClientHello")
	}
	return msg, nil
}

type derived struct {
	spec    *wiredin.ClientHelloSpec
	shuffle bool
	groups  int
	counts  string
	ech     []uint16
	suites  []wiredin.HPKESymmetricCipherSuite
}

// derive finds whether the captures shuffle their extensions, how many
// distinct hellos they hold, and which GREASE ECH payload lengths and
// cipher suites they drew.
func derive(hellos []*wiredin.ClientHelloSpec) (derived, error) {
	orders := map[string]bool{}
	for _, h := range hellos {
		orders[fmt.Sprint(ids(h.Extensions))] = true
	}
	d := derived{shuffle: len(orders) > 1}
	count := map[string]int{}
	var order []string
	for _, h := range hellos {
		h.ShuffleExtensions = d.shuffle
		c, err := canonical(h)
		if err != nil {
			return derived{}, err
		}
		if count[c] == 0 {
			order = append(order, c)
		}
		count[c]++
		for _, e := range h.Extensions {
			x, ok := e.(*wiredin.GREASEECHExtension)
			if !ok {
				continue
			}
			if !slices.Contains(d.ech, x.PayloadLengths[0]) {
				d.ech = append(d.ech, x.PayloadLengths[0])
			}
			if !slices.Contains(d.suites, x.CipherSuites[0]) {
				d.suites = append(d.suites, x.CipherSuites[0])
			}
		}
	}
	slices.Sort(d.ech)
	sortSuites(d.suites)
	d.groups = len(order)
	var parts []string
	for _, c := range order {
		parts = append(parts, fmt.Sprintf("%d of %d alike", count[c], len(hellos)))
	}
	d.counts = strings.Join(parts, ", ")
	d.spec = hellos[0]
	if d.shuffle {
		d.spec.Extensions = sortShuffled(d.spec.Extensions)
	}
	return d, nil
}

// echNote says when the captures' GREASE ECH drew a payload length or
// cipher suite the preset does not.
func (d derived) echNote(f presetFile) string {
	have := echOf(f)
	var extra []string
	for _, n := range d.ech {
		if !slices.Contains(have.PayloadLengths, n) {
			extra = append(extra, fmt.Sprintf("payload length %d", n))
		}
	}
	for _, c := range d.suites {
		if !slices.Contains(have.CipherSuites, c) {
			extra = append(extra, fmt.Sprintf("cipher suite KDF %d AEAD %d", c.KDF, c.AEAD))
		}
	}
	if len(extra) == 0 {
		return ""
	}
	return fmt.Sprintf("\n**Check:** the captures' GREASE ECH used %s, which the preset does not draw.\n", strings.Join(extra, ", "))
}

func echOf(f presetFile) wiredin.GREASEECHExtension {
	s, err := wiredin.UnmarshalSpecJSON(f.Spec)
	if err != nil {
		return wiredin.GREASEECHExtension{}
	}
	for _, e := range s.Extensions {
		if x, ok := e.(*wiredin.GREASEECHExtension); ok {
			return *x
		}
	}
	return wiredin.GREASEECHExtension{}
}

func sortSuites(s []wiredin.HPKESymmetricCipherSuite) {
	slices.SortFunc(s, func(a, b wiredin.HPKESymmetricCipherSuite) int {
		if a.KDF != b.KDF {
			return int(a.KDF) - int(b.KDF)
		}
		return int(a.AEAD) - int(b.AEAD)
	})
}

// newSpec is the captured spec with the previous preset's GREASE ECH
// lengths and suites (widened by any new ones) and the extensions a first
// hello never shows, such as the HelloRetryRequest cookie and pre_shared_key.
func (d derived) newSpec(prev presetFile) (*wiredin.ClientHelloSpec, []string, error) {
	spec := d.spec
	ech := echOf(prev)
	lengths, suites := slices.Clone(ech.PayloadLengths), slices.Clone(ech.CipherSuites)
	for _, n := range d.ech {
		if !slices.Contains(lengths, n) {
			lengths = append(lengths, n)
		}
	}
	for _, c := range d.suites {
		if !slices.Contains(suites, c) {
			suites = append(suites, c)
		}
	}
	slices.Sort(lengths)
	sortSuites(suites)
	for _, e := range spec.Extensions {
		if x, ok := e.(*wiredin.GREASEECHExtension); ok {
			x.PayloadLengths, x.CipherSuites = lengths, suites
		}
	}
	old, err := wiredin.UnmarshalSpecJSON(prev.Spec)
	if err != nil {
		return nil, nil, err
	}
	shown, err := renderParsed(prev)
	if err != nil {
		return nil, nil, err
	}
	seen := ids(shown.Extensions)
	var carried []string
	for i, e := range old.Extensions {
		if slices.Contains(seen, e.ExtensionID()) || slices.Contains(ids(spec.Extensions), e.ExtensionID()) {
			continue
		}
		carried = append(carried, extName(e))
		if _, ok := e.(*wiredin.PreSharedKeyExtension); ok {
			spec.Extensions = append(spec.Extensions, e)
			continue
		}
		at := min(i, len(spec.Extensions))
		if n := len(spec.Extensions); n > 0 {
			if _, ok := spec.Extensions[n-1].(*wiredin.PreSharedKeyExtension); ok && at == n {
				at = n - 1
			}
		}
		spec.Extensions = slices.Insert(spec.Extensions, at, e)
	}
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	return spec, carried, nil
}

func extName(e wiredin.Extension) string {
	b, err := wiredin.MarshalSpecJSON(&wiredin.ClientHelloSpec{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, Extensions: []wiredin.Extension{e}})
	if err != nil {
		return fmt.Sprint(e.ExtensionID())
	}
	var s struct {
		Extensions []struct{ Name string } `json:"extensions"`
	}
	json.Unmarshal(b, &s)
	return s.Extensions[0].Name
}

func ids(exts []wiredin.Extension) []uint16 {
	var out []uint16
	for _, e := range exts {
		out = append(out, e.ExtensionID())
	}
	return out
}

// sortShuffled orders the extensions Chrome shuffles by ID, leaving GREASE,
// padding and pre_shared_key where they are.
func sortShuffled(exts []wiredin.Extension) []wiredin.Extension {
	var idx []int
	var movable []wiredin.Extension
	for i, e := range exts {
		switch e.(type) {
		case *wiredin.GREASEExtension, *wiredin.PaddingExtension, *wiredin.PreSharedKeyExtension:
		default:
			idx = append(idx, i)
			movable = append(movable, e)
		}
	}
	slices.SortStableFunc(movable, func(a, b wiredin.Extension) int { return int(a.ExtensionID()) - int(b.ExtensionID()) })
	out := slices.Clone(exts)
	for k, i := range idx {
		out[i] = movable[k]
	}
	return out
}

// canonical is a parsed hello's spec as indented JSON, with its ECH payload
// lengths dropped and, when it shuffles, its extensions sorted.
func canonical(s *wiredin.ClientHelloSpec) (string, error) {
	c := *s
	if c.ShuffleExtensions {
		c.Extensions = sortShuffled(c.Extensions)
	}
	b, err := wiredin.MarshalSpecJSON(&c)
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return "", err
	}
	exts, _ := m["extensions"].([]any)
	for _, e := range exts {
		if x, ok := e.(map[string]any); ok {
			delete(x, "payload_lengths")
			delete(x, "hpke_suites")
		}
	}
	out, err := json.MarshalIndent(m, "", "  ")
	return string(out), err
}

// comparable is the canonical form of the first hello f's preset sends.
func comparable(f presetFile) (string, error) {
	s, err := renderParsed(f)
	if err != nil {
		return "", err
	}
	return canonical(s)
}

// renderParsed renders the first hello of f's preset and parses it back.
func renderParsed(f presetFile) (*wiredin.ClientHelloSpec, error) {
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	p, err := wiredin.UnmarshalProfileJSON(b)
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	defer server.Close()
	c, err := wiredin.UClient(client, &tls.Config{ServerName: "localhost"}, p)
	if err != nil {
		return nil, err
	}
	go func() {
		c.Handshake()
		client.Close()
	}()
	var raw []byte
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(server, hdr); err != nil {
			return nil, err
		}
		body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
		if _, err := io.ReadFull(server, body); err != nil {
			return nil, err
		}
		raw = append(append(raw, hdr...), body...)
		if msg, err := handshakeMessage(raw); err == nil {
			s, err := wiredin.ParseClientHello(msg)
			if err != nil {
				return nil, err
			}
			s.ShuffleExtensions = p.Spec().ShuffleExtensions
			return s, nil
		}
	}
}

// diffSpecs lists the lines that differ between two canonical specs.
func diffSpecs(old, now string) string {
	a, b := strings.Split(old, "\n"), strings.Split(now, "\n")
	var out []string
	for _, l := range a {
		if !slices.Contains(b, l) {
			out = append(out, "- "+strings.TrimSpace(l))
		}
	}
	for _, l := range b {
		if !slices.Contains(a, l) {
			out = append(out, "+ "+strings.TrimSpace(l))
		}
	}
	if len(out) == 0 {
		return ""
	}
	return "```diff\n" + strings.Join(out, "\n") + "\n```\n"
}

func newestOf(vs []string) string {
	var v string
	for _, x := range vs {
		if v == "" || compareVersions(x, v) > 0 {
			v = x
		}
	}
	return v
}

// compareVersions orders dotted versions numerically part by part, as the
// wiredin package does.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		x, errx := strconv.Atoi(pa[i])
		y, erry := strconv.Atoi(pb[i])
		if errx != nil || erry != nil {
			if c := strings.Compare(pa[i], pb[i]); c != 0 {
				return c
			}
			continue
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "\t")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// saveCapture copies a capture into testdata/browsers as <browser><major>.hex
// and returns its name there.
func saveCapture(repo, browser, major, src string) (string, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	name := browser + major + ".hex"
	for i := 2; ; i++ {
		if _, err := os.Stat(filepath.Join(repo, "testdata", "browsers", name)); errors.Is(err, os.ErrNotExist) {
			break
		}
		name = fmt.Sprintf("%s%s-%d.hex", browser, major, i)
	}
	return name, os.WriteFile(filepath.Join(repo, "testdata", "browsers", name), b, 0o644)
}

func addCaptureEntry(repo, file, preset string) error {
	path := filepath.Join(repo, "testdata", "browsers", "captures.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var entries []captureEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return err
	}
	entries = append(entries, captureEntry{file, preset, "localhost"})
	var buf bytes.Buffer
	buf.WriteString("[\n")
	for i, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.WriteString("\t" + string(line))
		if i < len(entries)-1 {
			buf.WriteString(",")
		}
		buf.WriteString("\n")
	}
	buf.WriteString("]\n")
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

type captureEntry struct {
	File   string `json:"file"`
	Preset string `json:"preset"`
	Host   string `json:"host"`
}
