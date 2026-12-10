package main

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	tagRE     = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)
	subjectRE = regexp.MustCompile(`^(\w+)(?:\(([^)]*)\))?(!?):\s*(.*)$`)
)

func gitOut(repo string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = repo
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

// Subjects returns the subjects of the commits after from up to to, oldest
// first, without merge commits.
func Subjects(repo, from, to string) ([]string, error) {
	out, err := gitOut(repo, "log", "--no-merges", "--reverse", "--format=%s", from+".."+to)
	if err != nil {
		return nil, err
	}
	var s []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l != "" {
			s = append(s, l)
		}
	}
	return s, nil
}

// Next returns the version after last for these subjects, or "" if there
// are none.
func Next(last string, subjects []string) (string, error) {
	m := tagRE.FindStringSubmatch(last)
	if m == nil {
		return "", fmt.Errorf("tag %q is not vMAJOR.MINOR.PATCH", last)
	}
	if len(subjects) == 0 {
		return "", nil
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	bump := "patch"
	for _, s := range subjects {
		c := subjectRE.FindStringSubmatch(s)
		if c == nil {
			continue
		}
		if c[3] == "!" && major > 0 {
			bump = "major"
			break
		}
		if c[1] == "feat" || c[3] == "!" {
			bump = "minor"
		}
	}
	switch bump {
	case "major":
		return fmt.Sprintf("v%d.0.0", major+1), nil
	case "minor":
		return fmt.Sprintf("v%d.%d.0", major, minor+1), nil
	}
	return fmt.Sprintf("v%d.%d.%d", major, minor, patch+1), nil
}

// PresetsOnly reports whether every subject is a preset update.
func PresetsOnly(subjects []string) bool {
	if len(subjects) == 0 {
		return false
	}
	for _, s := range subjects {
		c := subjectRE.FindStringSubmatch(s)
		if c == nil || c[2] != "presets" {
			return false
		}
	}
	return true
}

var browserNames = map[string]string{"chrome": "Chrome", "chrome-quic": "Chrome QUIC", "edge": "Edge", "firefox": "Firefox", "safari": "Safari", "android": "Android"}

// Notes returns the release notes for the commits after from up to to.
func Notes(repo, from, to string) (string, error) {
	subjects, err := Subjects(repo, from, to)
	if err != nil {
		return "", err
	}
	var feats, fixes []string
	for _, s := range subjects {
		c := subjectRE.FindStringSubmatch(s)
		if c == nil {
			continue
		}
		text := c[4]
		if c[2] != "" {
			text = c[2] + ": " + text
		}
		switch c[1] {
		case "feat":
			feats = append(feats, text)
		case "fix":
			fixes = append(fixes, text)
		}
	}
	var b strings.Builder
	section := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s\n\n", title)
		for _, i := range items {
			fmt.Fprintf(&b, "- %s\n", i)
		}
		b.WriteString("\n")
	}
	section("Features", feats)
	section("Fixes", fixes)
	presets, err := presetNotes(repo, from, to)
	if err != nil {
		return "", err
	}
	b.WriteString(presets)
	breaks, err := gitOut(repo, "show", to+":.github/apibreaks.txt")
	if err == nil {
		var lines []string
		for _, l := range strings.Split(breaks, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
		section("Breaking changes", lines)
	}
	return b.String(), nil
}

type presetDoc struct {
	BrowserVersions []string `json:"browser_versions"`
}

// presets is every preset file at a commit.
type presets struct {
	versions map[string][]string // by browser
	// By pin ("chrome-158"): the hello and stack its snapshot in
	// testdata/presets-golden records, "" if it has none.
	snapshot map[string]string
}

// presetsAt reads every preset file at rev.
func presetsAt(repo, rev string) (presets, error) {
	out, err := gitOut(repo, "ls-tree", "-r", "--name-only", rev, "presets")
	if err != nil {
		return presets{}, err
	}
	ps := presets{versions: map[string][]string{}, snapshot: map[string]string{}}
	for _, p := range strings.Fields(out) {
		if !strings.HasSuffix(p, ".json") {
			continue
		}
		c, err := gitOut(repo, "show", rev+":"+p)
		if err != nil {
			return presets{}, err
		}
		var d presetDoc
		if err := json.Unmarshal([]byte(c), &d); err != nil || len(d.BrowserVersions) == 0 {
			return presets{}, fmt.Errorf("%s at %s: no browser versions (%v)", p, rev, err)
		}
		browser := strings.Split(p, "/")[1]
		ps.versions[browser] = append(ps.versions[browser], d.BrowserVersions...)
		snapshot := ""
		oldest := slices.MinFunc(d.BrowserVersions, compareVersions)
		if s, err := gitOut(repo, "show", rev+":testdata/presets-golden/"+browser+"-"+oldest+".json"); err == nil {
			snapshot = helloAndStack(s)
		}
		for _, v := range d.BrowserVersions {
			ps.snapshot[browser+"-"+v] = snapshot
		}
	}
	return ps, nil
}

// helloAndStack is the Hello and Stack of a snapshot, or "" if it records no
// hello. The Stack's zero fields are left out, so that a new Stack field
// changes only the stacks that set it.
func helloAndStack(snapshot string) string {
	var m struct {
		Hello json.RawMessage
		Stack any
	}
	if err := json.Unmarshal([]byte(snapshot), &m); err != nil || m.Hello == nil {
		return ""
	}
	b, _ := json.Marshal(map[string]any{"Hello": m.Hello, "Stack": withoutZeros(m.Stack)})
	return string(b)
}

// withoutZeros is v without the object fields that are false, 0, "", null or
// empty once their own zero fields are gone.
func withoutZeros(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := map[string]any{}
	for k, x := range m {
		x = withoutZeros(x)
		switch y := x.(type) {
		case nil:
			continue
		case bool:
			if !y {
				continue
			}
		case float64:
			if y == 0 {
				continue
			}
		case string:
			if y == "" {
				continue
			}
		case map[string]any:
			if len(y) == 0 {
				continue
			}
		}
		out[k] = x
	}
	return out
}

func presetNotes(repo, from, to string) (string, error) {
	old, err := presetsAt(repo, from)
	if err != nil {
		return "", err
	}
	now, err := presetsAt(repo, to)
	if err != nil {
		return "", err
	}
	oldV, newV := old.versions, now.versions
	var rows, corrected []string
	browsers := make([]string, 0, len(newV))
	for k := range newV {
		browsers = append(browsers, k)
	}
	slices.Sort(browsers)
	for _, br := range browsers {
		var added []string
		for _, v := range newV[br] {
			if !slices.Contains(oldV[br], v) {
				added = append(added, v)
			}
		}
		before, after := newest(oldV[br]), newest(newV[br])
		if len(added) == 0 && before == after {
			continue
		}
		name := browserNames[br]
		if name == "" {
			name = br
		}
		if before == "" {
			before = "–"
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |", name, before, after, strings.Join(added, ", ")))
	}
	// A pin is corrected when the hello or stack its snapshot records
	// changed. A pin either release has no snapshot of is not compared.
	var unknown []string
	for pin, n := range now.snapshot {
		o, ok := old.snapshot[pin]
		switch {
		case !ok:
		case o == "" || n == "":
			unknown = append(unknown, pin)
		case o != n:
			corrected = append(corrected, pin)
		}
	}
	if len(rows) == 0 && len(corrected) == 0 && len(unknown) == 0 {
		return "", nil
	}
	var b strings.Builder
	b.WriteString("## Presets\n\n")
	if len(rows) > 0 {
		b.WriteString("| Browser | Default before | Default now | Newly pinnable |\n|---|---|---|---|\n")
		b.WriteString(strings.Join(rows, "\n") + "\n\n")
	}
	if len(corrected) > 0 {
		fmt.Fprintf(&b, "Corrected pins: %s. These presets now match their browser more closely; apps pinned to them send the corrected hello.\n\n", pinList(corrected))
	}
	if len(unknown) > 0 {
		fmt.Fprintf(&b, "Not compared, as %s has no snapshot of their hello: %s.\n\n", from, pinList(unknown))
	}
	return b.String(), nil
}

// pinList is pins in order, each in backticks.
func pinList(pins []string) string {
	slices.SortFunc(pins, comparePins)
	quoted := make([]string, len(pins))
	for i, p := range pins {
		quoted[i] = "`" + p + "`"
	}
	return strings.Join(quoted, ", ")
}

// comparePins orders pins by browser, then version.
func comparePins(a, b string) int {
	i, j := strings.LastIndexByte(a, '-'), strings.LastIndexByte(b, '-')
	if c := strings.Compare(a[:i], b[:j]); c != 0 {
		return c
	}
	return compareVersions(a[i+1:], b[j+1:])
}

func newest(vs []string) string {
	var v string
	for _, x := range vs {
		if v == "" || compareVersions(x, v) > 0 {
			v = x
		}
	}
	return v
}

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
