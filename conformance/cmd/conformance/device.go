package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

// deviceRun is where a run of lab/httpprobe/device.html belongs among the lab's: the client's
// suffix, and its place among the runs that share a client and a port there.
type deviceRun struct {
	suffix string
	order  int
}

// _deviceRuns maps the ports of lab/capture-device.sh, less the device's offset, to their runs,
// for all but those of the main set.
var _deviceRuns = map[int]deviceRun{
	8478: {suffix: "-idle"},
	8490: {suffix: "-more"},
	8491: {suffix: "-more"},
	8492: {suffix: "-more"},
	8495: {suffix: "-more"},
	8496: {suffix: "-more"},
	8497: {suffix: "-more"},
	8498: {suffix: "-more"},
	8500: {suffix: "-more", order: 1},
	8501: {suffix: "-more"},
	8502: {suffix: "-more"},
	8503: {suffix: "-nav"},
	8504: {suffix: "-nav"},
}

// Requests to the ports from _firstExtra up belong to no run: the page's report and a wait.
const _firstExtra = 8505

// _unstable is the port whose DATA and WINDOW_UPDATEs interleave anew each run (README).
const _unstable = 8489

// _runEnd is the silence, in milliseconds, after which a connection closed because the device
// was done with it. A lab client closes its connections at once instead.
const _runEnd = 10_000

// _labLanguage replaces the device's own Accept-Language.
const _labLanguage = "en-US,en;q=0.9"

var _h1Language = regexp.MustCompile(`(?i)(\r\naccept-language: )[^\r]*`)

// recordDevice turns the records of results/device/<name> into the transcripts the lab's runs
// would have left for client: results/transcripts/<client>, <client>-more, -nav and -idle. The
// device's address, its page's path and its language become the lab's.
func recordDevice(lab, name, client string, stdout io.Writer) error {
	files, _ := filepath.Glob(filepath.Join(lab, "results", "device", name, "*.json"))
	if len(files) == 0 {
		return fmt.Errorf("no records of %s", name)
	}
	type key struct {
		client string
		port   int
	}
	type conn struct {
		order int
		transcript.HTTPConn
	}
	byKey := make(map[key][]conn)
	skipped := 0
	for _, f := range files {
		var c transcript.HTTPConn
		if err := readJSON(f, &c); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		host, port, ok := deviceAddress(c)
		if !ok || c.Page || port >= _firstExtra || port == _unstable {
			skipped++
			continue
		}
		run := _deviceRuns[port]
		k := key{client: client + run.suffix, port: c.Port}
		c, err := asLab(c, host, "http-"+k.client+".lab", k.port)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if c.Close.Idle >= _runEnd && run.suffix != "-idle" {
			c.Close.Idle = 0
		}
		byKey[k] = append(byKey[k], conn{order: run.order, HTTPConn: c})
	}
	for _, suffix := range []string{"", "-more", "-nav", "-idle"} {
		dir := filepath.Join(lab, "results", "transcripts", client+suffix, "http")
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	for k, conns := range byKey {
		slices.SortStableFunc(conns, func(a, b conn) int {
			return cmp.Or(cmp.Compare(a.order, b.order), a.Accepted.Compare(b.Accepted))
		})
		t := transcript.HTTPTranscript{Client: k.client, Port: k.port}
		for _, c := range conns {
			t.Conns = append(t.Conns, c.HTTPConn)
		}
		path := filepath.Join(lab, "results", "transcripts", k.client, "http", fmt.Sprintf("%d.json", k.port))
		if err := saveJSON(path, t); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "%d records: %d transcripts, %d connections outside the runs\n", len(files), len(byKey), skipped)
	return nil
}

var (
	_h1Host    = regexp.MustCompile(`(?i)\r\nhost: ([^\r]*):(\d+)\r`)
	_authority = regexp.MustCompile(`^(.*):(\d+)$`)
)

// deviceAddress returns the host c's first request names, and its port less the device's offset.
func deviceAddress(c transcript.HTTPConn) (host string, port int, ok bool) {
	var m []string
	if len(c.Requests) > 0 {
		m = _h1Host.FindStringSubmatch(c.Requests[0].Head)
	}
	for _, f := range c.Frames {
		for _, h := range f.Fields {
			if m == nil && h.Name == ":authority" {
				m = _authority.FindStringSubmatch(h.Value)
			}
		}
	}
	if m == nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, false
	}
	return m[1], 8000 + n%1000, true
}

// asLab rewrites what c's requests say of host, at any port, to labHost at port.
func asLab(c transcript.HTTPConn, host, labHost string, port int) (transcript.HTTPConn, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return c, err
	}
	b = regexp.MustCompile(regexp.QuoteMeta(host)+`:\d+`).ReplaceAll(b, fmt.Appendf(nil, "%s:%d", labHost, port))
	b = regexp.MustCompile(`/lab/device\b`).ReplaceAll(b, []byte("/lab/page"))
	var out transcript.HTTPConn
	if err := json.Unmarshal(b, &out); err != nil {
		return c, err
	}
	out.SNI = labHost
	for i := range out.Requests {
		out.Requests[i].Head = _h1Language.ReplaceAllString(out.Requests[i].Head, "${1}"+_labLanguage)
	}
	for _, f := range out.Frames {
		for i := range f.Fields {
			if f.Fields[i].Name == "accept-language" {
				f.Fields[i].Value = _labLanguage
			}
		}
	}
	return out, nil
}
