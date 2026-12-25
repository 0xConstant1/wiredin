// Command conformance records lab transcripts, sets goldens from the real
// clients, and diffs the profiles under test against them. -layer picks
// what it reads: TLS transcripts from the pcaps, or HTTP records from
// httpprobe, kept in an http directory beside each client's TLS files.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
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

// layer is what the verbs read: where its files sit under each client's
// transcripts and goldens, how the lab's raw captures become them, and how
// one becomes steps.
type layer struct {
	dir    string
	record func(lab string, stdout io.Writer) error
	shape  func(path string) (transcript.Shape, error)
	// optional are step prefixes diff checks only in a connection whose
	// golden has such a step: goldens recorded before the pcap was read
	// have none.
	optional []string
}

var _layers = map[string]layer{
	"tls": {record: record, shape: tlsShape},
	"http": {
		dir: "http", record: recordHTTP, shape: httpShape,
		optional: []string{"c:w[", "tcp:keepalive"},
	},
}

const _usage = "usage: conformance record|golden|diff [-layer tls|http] -lab <dir> ... | steps [-layer http] <transcript.json> | compare [-layer http] <transcripts A> <transcripts B> | device -lab <dir> <capture> <client>"

func run(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, _usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stdout)
	lab := fs.String("lab", "lab", "the lab directory")
	tier := fs.String("tier", "ci", "reference tier, as named in refs.json")
	baseline := fs.String("baseline", "", "diff lines to tolerate")
	add := fs.Bool("add", false, "golden keeps the goldens there are and adds the runs that differ from each")
	prefix := fs.String("prefix", "wiredin-", "the client under test for profile p is <prefix>p")
	layerName := fs.String("layer", "tls", "tls or http")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	l, ok := _layers[*layerName]
	if !ok {
		fmt.Fprintf(stdout, "error: unknown layer %q\n", *layerName)
		return 2
	}
	var err error
	code := 0
	switch {
	case args[0] == "steps" && fs.NArg() == 1:
		err = steps(l, fs.Arg(0), stdout)
	case args[0] == "compare" && fs.NArg() == 2:
		code, err = compareRuns(l, fs.Arg(0), fs.Arg(1), stdout)
	case args[0] == "device" && fs.NArg() == 2:
		err = recordDevice(*lab, fs.Arg(0), fs.Arg(1), stdout)
	case fs.NArg() > 0:
		fmt.Fprintln(stdout, _usage)
		return 2
	case args[0] == "record":
		err = l.record(*lab, stdout)
	case args[0] == "golden":
		err = golden(l, *lab, *tier, *add, stdout)
	case args[0] == "diff":
		code, err = diff(l, *lab, *tier, *prefix, *baseline, stdout)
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
	from := map[string]string{} // the capture each transcript came from, by its path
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
			out := filepath.Join(res, "transcripts", t.Client, fmt.Sprintf("%d.json", t.Port))
			if prev := from[out]; prev != "" {
				return fmt.Errorf("%s and %s both hold connections of %s to %d; each port has one capture", prev, filepath.Base(p), t.Client, t.Port)
			}
			from[out] = filepath.Base(p)
			if err := saveJSON(out, t); err != nil {
				return err
			}
		}
	}
	return nil
}

func saveJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "\t")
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

func steps(l layer, path string, stdout io.Writer) error {
	s, err := l.shape(path)
	if err != nil {
		return err
	}
	for i, c := range s.Conns {
		fmt.Fprintf(stdout, "conn%d: %s\n", i, strings.Join(c.Steps, " "))
	}
	return nil
}

// golden copies each reference client's files of the layer to its goldens,
// replacing the ones there.
// golden makes the reference clients' transcripts the goldens. With add it keeps the goldens there
// are, and stores a transcript as another variant of its port's, <port>~<n>.json, when a
// connection of it differs from every variant's. It refuses one with fewer connections than the
// golden, which a set cut short by LAB_MODES leaves.
func golden(l layer, lab, tier string, add bool, stdout io.Writer) error {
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
		src := filepath.Join(lab, "results", "transcripts", name, l.dir)
		files, _ := filepath.Glob(filepath.Join(src, "*.json"))
		if len(files) == 0 {
			return fmt.Errorf("no transcripts for %s in %s", name, src)
		}
		dst := filepath.Join(lab, "..", "golden", name, l.dir)
		old, _ := filepath.Glob(filepath.Join(dst, "*.json"))
		for _, f := range old {
			if add {
				break
			}
			if err := os.Remove(f); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			to := filepath.Join(dst, filepath.Base(f))
			if add {
				if to, err = variantPath(l, f, dst); err != nil {
					return err
				}
			}
			if to == "" {
				continue
			}
			if add && filepath.Base(to) != filepath.Base(f) {
				fmt.Fprintf(stdout, "%s: added %s\n", name, filepath.Base(to))
			}
			if err := os.WriteFile(to, b, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

// variantPath returns where transcript f goes among the goldens in dst, "" when they have it.
func variantPath(l layer, f, dst string) (string, error) {
	got, err := l.shape(f)
	if err != nil {
		return "", err
	}
	port := portOf(f)
	known, err := variants(l, dst, port)
	if err != nil {
		return "", err
	}
	switch {
	case len(known) == 0:
		return filepath.Join(dst, fmt.Sprintf("%d.json", port)), nil
	case len(got.Conns) < len(known[0].Conns):
		return "", fmt.Errorf("%s has %d connections, its golden %d", f, len(got.Conns), len(known[0].Conns))
	case len(diffVariants("", port, known, got, nil)) == 0:
		return "", nil
	}
	return filepath.Join(dst, fmt.Sprintf("%d~%d.json", port, len(known)+1)), nil
}

// variants reads the goldens of port in dir: <port>.json, then <port>~2.json and on.
func variants(l layer, dir string, port int) ([]transcript.Shape, error) {
	var out []transcript.Shape
	for name := fmt.Sprintf("%d.json", port); ; name = fmt.Sprintf("%d~%d.json", port, len(out)+1) {
		s, err := l.shape(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func tlsShape(path string) (transcript.Shape, error) {
	var t transcript.Transcript
	if err := readJSON(path, &t); err != nil {
		return transcript.Shape{}, err
	}
	return transcript.Normalize(t), nil
}

func httpShape(path string) (transcript.Shape, error) {
	var t transcript.HTTPTranscript
	if err := readJSON(path, &t); err != nil {
		return transcript.Shape{}, err
	}
	var s transcript.Shape
	for _, c := range t.Conns {
		s.Conns = append(s.Conns, transcript.ConnShape{Steps: transcript.NormalizeHTTP(c)})
	}
	return s, nil
}

func diff(l layer, lab, tier, prefix, baseline string, stdout io.Writer) (int, error) {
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
		dir := filepath.Join(lab, "..", "golden", byProfile[p], l.dir)
		goldens, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		var ports []int
		for _, g := range goldens {
			ports = append(ports, portOf(g))
		}
		slices.Sort(ports)
		client := prefix + p
		for _, port := range slices.Compact(ports) {
			want, err := variants(l, dir, port)
			if err != nil {
				return 0, err
			}
			got, err := l.shape(filepath.Join(lab, "results", "transcripts", client, l.dir,
				fmt.Sprintf("%d.json", port)))
			var lines []string
			switch {
			case os.IsNotExist(err):
				lines = []string{fmt.Sprintf("%s %d missing", client, port)}
			case err != nil:
				return 0, err
			default:
				lines = diffVariants(client, port, want, got, l.optional)
			}
			for _, line := range lines {
				fmt.Fprintln(stdout, line)
				if !tolerated[line] {
					code = 1
				}
			}
		}
	}
	return code, nil
}

// dropOptional removes from each of got's connections the optional steps
// of a kind its golden connection has none of.
func dropOptional(prefixes []string, want, got transcript.Shape) transcript.Shape {
	out := transcript.Shape{Conns: make([]transcript.ConnShape, len(got.Conns))}
	for i, c := range got.Conns {
		var w []string
		if i < len(want.Conns) {
			w = want.Conns[i].Steps
		}
		steps := c.Steps
		for _, p := range prefixes {
			if !slices.ContainsFunc(w, func(s string) bool { return strings.HasPrefix(s, p) }) {
				steps = slices.DeleteFunc(slices.Clone(steps), func(s string) bool { return strings.HasPrefix(s, p) })
			}
		}
		out.Conns[i] = transcript.ConnShape{Steps: steps}
	}
	return out
}

// portOf returns the port of a transcript or of any variant of a golden.
func portOf(path string) int {
	port, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(path), ".json"), "~")
	n, _ := strconv.Atoi(port)
	return n
}

// compareRuns compares the transcripts two runs have in common, to show what
// is not stable between runs.
func compareRuns(l layer, a, b string, stdout io.Writer) (int, error) {
	files, err := filepath.Glob(filepath.Join(a, "*", l.dir, "*.json"))
	if err != nil {
		return 0, err
	}
	slices.Sort(files)
	code := 0
	for _, fa := range files {
		rel, _ := filepath.Rel(a, fa)
		sb, err := l.shape(filepath.Join(b, rel))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		sa, err := l.shape(fa)
		if err != nil {
			return 0, err
		}
		client, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		for _, line := range diffLines(client, portOf(fa), sa, sb) {
			fmt.Fprintln(stdout, line)
			code = 1
		}
	}
	return code, nil
}

// recordHTTP groups httpprobe's records by client and port into
// results/transcripts/<client>/http/<port>.json. Clients dial
// http-<client>.lab, so the server name says whose a connection is.
func recordHTTP(lab string, stdout io.Writer) error {
	res := filepath.Join(lab, "results")
	files, _ := filepath.Glob(filepath.Join(res, "http", "*.json"))
	if len(files) == 0 {
		return fmt.Errorf("no records in %s", filepath.Join(res, "http"))
	}
	type key struct {
		client string
		port   int
	}
	pcap, err := httpCaptures(filepath.Join(res, "pcap", "http.pcap"))
	if err != nil {
		return err
	}
	byKey := map[key][]transcript.HTTPConn{}
	dropped, pages, spares, unaligned := 0, 0, 0, 0
	for _, f := range files {
		var c transcript.HTTPConn
		if err := readJSON(f, &c); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		name, ok := httpClient(c.SNI)
		if !ok {
			dropped++
			continue
		}
		if p, ok := pcap.find(c); ok && !transcript.AttachCapture(&c, p) {
			unaligned++
		}
		k := key{client: name, port: c.Port}
		switch {
		case c.Page:
			pages++
		case isSpare(c):
			spares++
		default:
			byKey[k] = append(byKey[k], c)
		}
	}
	old, _ := filepath.Glob(filepath.Join(res, "transcripts", "*", "http"))
	for _, d := range old {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	for k, conns := range byKey {
		slices.SortStableFunc(conns, func(a, b transcript.HTTPConn) int { return a.Accepted.Compare(b.Accepted) })
		t := transcript.HTTPTranscript{Client: k.client, Port: k.port, Conns: conns}
		if err := saveJSON(filepath.Join(res, "transcripts", k.client, "http", fmt.Sprintf("%d.json", k.port)), t); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "%d records: %d transcripts, %d browser page loads, %d connections from unknown clients\n", len(files), len(byKey), pages, dropped)
	if spares > 0 {
		fmt.Fprintf(stdout, "%d connections that carried no request\n", spares)
	}
	if unaligned > 0 {
		fmt.Fprintf(stdout, "%d connections whose records the pcap did not line up\n", unaligned)
	}
	return nil
}

// captures holds a pcap's connections by client address and server port.
type captures map[string][]transcript.PcapConn

// httpCaptures reads capture-http's pcap, if there is one.
func httpCaptures(path string) (captures, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	conns, err := transcript.ParseConns(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	caps := captures{}
	for _, c := range conns {
		k := captureKey(c.Client.String(), int(c.Server.Port()))
		caps[k] = append(caps[k], c)
	}
	return caps, nil
}

func captureKey(client string, port int) string { return fmt.Sprintf("%s>%d", client, port) }

// find returns the captured connection the probe recorded as c: the one
// from its address to its port that started nearest its accept, within a
// second, as a client may reuse a port.
func (caps captures) find(c transcript.HTTPConn) (transcript.Conn, bool) {
	var (
		best transcript.Conn
		gap  = time.Second
	)
	for _, p := range caps[captureKey(c.Remote, c.Port)] {
		if d := p.Start.Sub(c.Accepted).Abs(); d < gap {
			best, gap = p.Conn, d
		}
	}
	return best, gap < time.Second
}

// isSpare reports whether a connection carried no request: a socket a
// browser opened ahead of need (Chrome opens one or two per navigation) and
// closed unused. Whether it opens one is timing. One it opened while the page
// loaded and then sent a fetch on is the fetch's, however early it came.
func isSpare(c transcript.HTTPConn) bool {
	return len(c.Requests) == 0 && !slices.ContainsFunc(c.Frames, func(f transcript.ClientFrame) bool { return f.Type == "HEADERS" })
}

func httpClient(sni string) (string, bool) {
	rest, ok := strings.CutPrefix(sni, "http-")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rest, ".lab")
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

// _stepTime matches the times in a step: the silence before a close, GOAWAY
// or PING, the gap between PINGs and the TCP keep-alive probes' times.
var _stepTime = regexp.MustCompile(`\b(idle|gap|after|every)=(\d+)s`)

// sameStep reports whether two steps are equal, their times within a
// tolerance.
func sameStep(want, got string) bool {
	if want == got {
		return true
	}
	w, g := _stepTime.FindAllStringSubmatch(want, -1), _stepTime.FindAllStringSubmatch(got, -1)
	if len(w) == 0 || _stepTime.ReplaceAllString(want, "$1") != _stepTime.ReplaceAllString(got, "$1") {
		return false
	}
	for i := range w {
		a, _ := strconv.Atoi(w[i][2])
		b, _ := strconv.Atoi(g[i][2])
		if max(a-b, b-a) > timeTolerance(w[i][1], a) {
			return false
		}
	}
	return true
}

// timeTolerance is how far the time after word may be from want, in seconds.
// A client's own idle timers run on a pool's sweep, seconds apart. TCP's
// keep-alive runs on the kernel's timer wheel, which may fire an eighth late.
func timeTolerance(word string, want int) int {
	if word == "after" || word == "every" {
		return max(2, want/8)
	}
	return max(2, want/20)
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
			if sameStep(want[i], got[j]) {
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
		if i < n && j < m && sameStep(want[i], got[j]) {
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

// diffVariants compares each connection with the variant it is closest to, since two of a
// client's connections vary apart from each other.
func diffVariants(client string, port int, want []transcript.Shape, got transcript.Shape, optional []string) []string {
	conns := len(got.Conns)
	for _, w := range want {
		conns = max(conns, len(w.Conns))
	}
	var lines []string
	for c := range conns {
		var best []string
		for i, w := range want {
			only := onlyConn(w, c)
			l := diffLines(client, port, only, dropOptional(optional, only, onlyConn(got, c)))
			if i == 0 || len(l) < len(best) {
				best = l
			}
		}
		lines = append(lines, best...)
	}
	return lines
}

// onlyConn returns s with every connection but i empty.
func onlyConn(s transcript.Shape, i int) transcript.Shape {
	out := transcript.Shape{Conns: make([]transcript.ConnShape, i+1)}
	if i < len(s.Conns) {
		out.Conns[i] = s.Conns[i]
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
