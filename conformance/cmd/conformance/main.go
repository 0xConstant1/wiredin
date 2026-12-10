// Command conformance records lab transcripts, sets goldens from the real
// clients, and diffs the profiles under test against them.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

// refs.json maps each profile to its reference client per tier.
type refs map[string]map[string]string

func run(args []string, stdout io.Writer) int {
	if len(args) == 2 && args[0] == "steps" {
		t, err := readTranscript(args[1])
		if err != nil {
			fmt.Fprintln(stdout, "error:", err)
			return 2
		}
		for i, c := range transcript.Normalize(t).Conns {
			fmt.Fprintf(stdout, "conn%d: %s\n", i, strings.Join(c.Steps, " "))
		}
		return 0
	}
	if len(args) == 3 && args[0] == "compare" {
		code, err := compareRuns(args[1], args[2], stdout)
		if err != nil {
			fmt.Fprintln(stdout, "error:", err)
			return 2
		}
		return code
	}
	if len(args) == 0 {
		fmt.Fprintln(stdout, "usage: conformance record|golden|diff -lab <dir> ... | steps <transcript.json> | compare <transcripts A> <transcripts B>")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stdout)
	lab := fs.String("lab", "lab", "the lab directory")
	tier := fs.String("tier", "ci", "reference tier, as named in refs.json")
	baseline := fs.String("baseline", "", "diff lines to tolerate")
	prefix := fs.String("prefix", "wiredin-", "the client under test for profile p is <prefix>p")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "record":
		err = record(*lab, stdout)
	case "golden":
		err = golden(*lab, *tier)
	case "diff":
		code, err = diff(*lab, *tier, *prefix, *baseline, stdout)
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 2
	}
	return code
}

func record(lab string, stdout io.Writer) error {
	res := filepath.Join(lab, "results")
	who, err := loadClients(filepath.Join(res, "ip"))
	if err != nil {
		return err
	}
	pcaps, _ := filepath.Glob(filepath.Join(res, "pcap", "*.pcap"))
	if len(pcaps) == 0 {
		return fmt.Errorf("no captures in %s", filepath.Join(res, "pcap"))
	}
	for _, p := range pcaps {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		ts, dropped, err := transcript.Parse(f, who)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		fmt.Fprintf(stdout, "%s: %d transcripts, %d connections from unknown clients\n", filepath.Base(p), len(ts), dropped)
		for _, t := range ts {
			if err := writeTranscript(filepath.Join(res, "transcripts", t.Client, fmt.Sprintf("%d.json", t.Port)), t); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeTranscript(path string, t transcript.Transcript) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t, "", "\t")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// loadRefs returns the profiles with a reference in tier, sorted, and their
// references.
func loadRefs(lab, tier string) ([]string, map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(lab, "..", "refs.json"))
	if err != nil {
		return nil, nil, err
	}
	var all refs
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, nil, err
	}
	byProfile := map[string]string{}
	var profiles []string
	for p, r := range all {
		if name := r[tier]; name != "" {
			byProfile[p] = name
			profiles = append(profiles, p)
		}
	}
	if len(profiles) == 0 {
		return nil, nil, fmt.Errorf("no profile has a %q reference", tier)
	}
	slices.Sort(profiles)
	return profiles, byProfile, nil
}

func golden(lab, tier string) error {
	profiles, byProfile, err := loadRefs(lab, tier)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, p := range profiles {
		name := byProfile[p]
		if done[name] {
			continue
		}
		done[name] = true
		src := filepath.Join(lab, "results", "transcripts", name)
		files, _ := filepath.Glob(filepath.Join(src, "*.json"))
		if len(files) == 0 {
			return fmt.Errorf("no transcripts for %s in %s", name, src)
		}
		dst := filepath.Join(lab, "..", "golden", name)
		if err := os.RemoveAll(dst); err != nil {
			return err
		}
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dst, filepath.Base(f)), b, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func readTranscript(path string) (transcript.Transcript, error) {
	var t transcript.Transcript
	b, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	return t, json.Unmarshal(b, &t)
}

func diff(lab, tier, prefix, baseline string, stdout io.Writer) (int, error) {
	profiles, byProfile, err := loadRefs(lab, tier)
	if err != nil {
		return 0, err
	}
	tolerated := map[string]bool{}
	if baseline != "" {
		f, err := os.Open(baseline)
		if err != nil {
			return 0, err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			tolerated[strings.TrimSpace(sc.Text())] = true
		}
		f.Close()
	}
	code := 0
	for _, p := range profiles {
		goldens, _ := filepath.Glob(filepath.Join(lab, "..", "golden", byProfile[p], "*.json"))
		slices.SortFunc(goldens, func(a, b string) int { return portOf(a) - portOf(b) })
		client := prefix + p
		for _, g := range goldens {
			want, err := readTranscript(g)
			if err != nil {
				return 0, err
			}
			got, err := readTranscript(filepath.Join(lab, "results", "transcripts", client, filepath.Base(g)))
			if err != nil && !os.IsNotExist(err) {
				return 0, err
			}
			for _, line := range diffLines(client, portOf(g), transcript.Normalize(want), transcript.Normalize(got)) {
				fmt.Fprintln(stdout, line)
				if !tolerated[line] {
					code = 1
				}
			}
		}
	}
	return code, nil
}

func portOf(path string) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(filepath.Base(path), ".json"))
	return n
}

// compareRuns compares the transcripts two runs have in common, to show what
// is not stable between runs.
func compareRuns(a, b string, stdout io.Writer) (int, error) {
	files, err := filepath.Glob(filepath.Join(a, "*", "*.json"))
	if err != nil {
		return 0, err
	}
	slices.Sort(files)
	code := 0
	for _, fa := range files {
		rel, _ := filepath.Rel(a, fa)
		tb, err := readTranscript(filepath.Join(b, rel))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		ta, err := readTranscript(fa)
		if err != nil {
			return 0, err
		}
		for _, line := range diffLines(filepath.Base(filepath.Dir(fa)), portOf(fa), transcript.Normalize(ta), transcript.Normalize(tb)) {
			fmt.Fprintln(stdout, line)
			code = 1
		}
	}
	return code, nil
}

type span struct {
	name       string
	start, end time.Time // zero: unbounded
}

// loadClients reads results/ip: one file per client, "<ip> [<start unix>]"
// and an optional "end <unix>" line. Docker reuses the addresses of exited
// containers, so a client owns its address only between start and end. The
// times are whole seconds, rounded down, so a client's connections fall in
// [start, end+1s); a connection in no such span goes to one that holds it
// with a second of slack each side. Two clients one after the other on an
// address overlap only in their slack.
func loadClients(dir string) (transcript.Who, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	if len(files) == 0 {
		return nil, fmt.Errorf("no client addresses in %s", dir)
	}
	spans := map[string][]span{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		s := span{name: strings.TrimSuffix(filepath.Base(f), ".txt")}
		var ip string
		for _, line := range strings.Split(string(b), "\n") {
			fs := strings.Fields(line)
			switch {
			case len(fs) == 0:
			case fs[0] == "end" && len(fs) == 2:
				s.end = unix(fs[1]).Add(time.Second)
			default:
				ip = fs[0]
				if len(fs) == 2 {
					s.start = unix(fs[1])
				}
			}
		}
		if ip == "" {
			return nil, fmt.Errorf("%s: no address", f)
		}
		spans[ip] = append(spans[ip], s)
	}
	return func(ip string, at time.Time) (string, bool) {
		for _, slack := range []time.Duration{0, time.Second} {
			for _, s := range spans[ip] {
				if (s.start.IsZero() || !at.Before(s.start.Add(-slack))) && (s.end.IsZero() || at.Before(s.end.Add(slack))) {
					return s.name, true
				}
			}
		}
		return "", false
	}, nil
}

func unix(s string) time.Time {
	n, _ := strconv.ParseInt(s, 10, 64)
	return time.Unix(n, 0)
}

// stepDiff is one run of steps where two connections differ: Want from the
// reference starting at its step Index, and Got in its place.
type stepDiff struct {
	Index     int
	Want, Got []string
}

// alignSteps lines want and got up by their longest common subsequence and
// returns the runs between matched steps.
func alignSteps(want, got []string) []stepDiff {
	n, m := len(want), len(got)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if want[i] == got[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []stepDiff
	var cur *stepDiff
	i, j := 0, 0
	for i < n || j < m {
		if i < n && j < m && want[i] == got[j] {
			if cur != nil {
				out = append(out, *cur)
				cur = nil
			}
			i, j = i+1, j+1
			continue
		}
		if cur == nil {
			cur = &stepDiff{Index: i}
		}
		if j >= m || (i < n && lcs[i+1][j] >= lcs[i][j+1]) {
			cur.Want = append(cur.Want, want[i])
			i++
		} else {
			cur.Got = append(cur.Got, got[j])
			j++
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

// diffLines returns a line per differing run of steps in each connection.
func diffLines(client string, port int, want, got transcript.Shape) []string {
	var lines []string
	for c := range max(len(want.Conns), len(got.Conns)) {
		var w, g []string
		if c < len(want.Conns) {
			w = want.Conns[c].Steps
		}
		if c < len(got.Conns) {
			g = got.Conns[c].Steps
		}
		for _, d := range alignSteps(w, g) {
			lines = append(lines, fmt.Sprintf("%s %d conn%d step%d want=%s got=%s", client, port, c, d.Index, strings.Join(d.Want, ","), strings.Join(d.Got, ",")))
		}
	}
	return lines
}
