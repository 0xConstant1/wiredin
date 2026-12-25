package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/conformance/transcript"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// newLab lays out <root>/lab/results and <root>/refs.json, returns the lab dir.
func newLab(t *testing.T, refs string) string {
	t.Helper()
	root := t.TempDir()
	lab := filepath.Join(root, "lab")
	if err := os.MkdirAll(filepath.Join(lab, "results"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "refs.json"), []byte(refs), 0o644); err != nil {
		t.Fatal(err)
	}
	return lab
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func alertTranscript(client string, desc int) transcript.Transcript {
	return transcript.Transcript{Client: client, Port: 8441, Conns: []transcript.Conn{{
		Events: []transcript.Event{{Dir: "c", Kind: "alert", Level: 2, Type: desc}, {Dir: "c", Kind: "fin"}},
		Close:  "c-fin",
	}}}
}

const dotnetRefs = `{"dotnet": {"ci": "dotnet"}}`

func TestDiffAgainstGolden(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	writeJSON(t, filepath.Join(lab, "..", "golden", "dotnet", "8441.json"), alertTranscript("dotnet", 40))
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "wiredin-dotnet", "8441.json"), alertTranscript("wiredin-dotnet", 71))
	var out bytes.Buffer
	code := run([]string{"diff", "-lab", lab, "-tier", "ci"}, &out)
	if code != 1 || !strings.Contains(out.String(), "wiredin-dotnet 8441 conn0 step0 want=c:alert2.40 got=c:alert2.71") {
		t.Fatalf("code %d, output:\n%s", code, out.String())
	}
}

func TestDiffBaselineSuppresses(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	writeJSON(t, filepath.Join(lab, "..", "golden", "dotnet", "8441.json"), alertTranscript("dotnet", 40))
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "wiredin-dotnet", "8441.json"), alertTranscript("wiredin-dotnet", 71))
	var first bytes.Buffer
	run([]string{"diff", "-lab", lab, "-tier", "ci"}, &first)
	base := filepath.Join(t.TempDir(), "baseline.txt")
	if err := os.WriteFile(base, first.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{"diff", "-lab", lab, "-tier", "ci", "-baseline", base}, &out); code != 0 {
		t.Fatalf("code %d, output:\n%s", code, out.String())
	}
}

// TestGoldenAdd checks that golden -add keeps only runs unlike the goldens there are, and that
// diff then takes a run like any of them.
func TestGoldenAdd(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	command := func(args ...string) int {
		t.Helper()
		var out bytes.Buffer
		code := run(append(args, "-lab", lab, "-tier", "ci"), &out)
		t.Log(out.String())
		return code
	}
	for _, alert := range []int{40, 71, 40, 71} {
		writeJSON(t, filepath.Join(lab, "results", "transcripts", "dotnet", "8441.json"), alertTranscript("dotnet", alert))
		if code := command("golden", "-add"); code != 0 {
			t.Fatalf("golden -add = %d", code)
		}
	}
	files, _ := filepath.Glob(filepath.Join(lab, "..", "golden", "dotnet", "*.json"))
	if len(files) != 2 {
		t.Fatalf("goldens %q, want 8441.json and 8441~2.json", files)
	}
	for alert, want := range map[int]int{40: 0, 71: 0, 80: 1} {
		writeJSON(t, filepath.Join(lab, "results", "transcripts", "wiredin-dotnet", "8441.json"), alertTranscript("wiredin-dotnet", alert))
		if code := command("diff"); code != want {
			t.Errorf("diff of alert %d = %d, want %d", alert, code, want)
		}
	}
}

func TestDiffMissingClientTranscript(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	writeJSON(t, filepath.Join(lab, "..", "golden", "dotnet", "8441.json"), alertTranscript("dotnet", 40))
	var out bytes.Buffer
	if code := run([]string{"diff", "-lab", lab, "-tier", "ci"}, &out); code != 1 || out.String() != "wiredin-dotnet 8441 missing\n" {
		t.Fatalf("code %d, output:\n%s", code, out.String())
	}
}

func TestGoldenTier(t *testing.T) {
	lab := newLab(t, `{
		"prowlarr":  {"app": "prowlarr-app",  "ci": "dotnet"},
		"radarr":    {"app": "prowlarr-app",  "ci": "dotnet"},
		"nzbhydra2": {"app": "nzbhydra2-app", "ci": "okhttp"},
		"sabnzbd":   {"app": "python",        "ci": "python"},
		"nzbget":    {"app": "nzbget-app",    "ci": "curl"},
		"chrome":    {"browser": "chrome"}}`)
	for _, c := range []string{"dotnet", "okhttp", "python", "curl", "prowlarr-app", "nzbget-app", "chrome", "wiredin-dotnet"} {
		writeJSON(t, filepath.Join(lab, "results", "transcripts", c, "8441.json"), alertTranscript(c, 40))
	}
	var out bytes.Buffer
	if code := run([]string{"golden", "-lab", lab, "-tier", "ci"}, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	entries, _ := os.ReadDir(filepath.Join(lab, "..", "golden"))
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != "curl,dotnet,okhttp,python" {
		t.Fatalf("golden dirs: %v", got)
	}
}

func TestRecord(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	res := filepath.Join(lab, "results")
	if err := os.MkdirAll(filepath.Join(res, "ip"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(res, "ip", "dotnet.txt"), []byte("10.0.0.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(res, "pcap"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeSYN(t, filepath.Join(res, "pcap", "tls.pcap"))

	var out bytes.Buffer
	if code := run([]string{"record", "-lab", lab}, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	b, err := os.ReadFile(filepath.Join(res, "transcripts", "dotnet", "8441.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tr transcript.Transcript
	if err := json.Unmarshal(b, &tr); err != nil || tr.Client != "dotnet" || len(tr.Conns) != 1 {
		t.Fatalf("transcript %s (%v)", b, err)
	}

	// Another capture that saw the same port must not replace the transcript.
	writeSYN(t, filepath.Join(res, "pcap", "dhe.pcap"))
	out.Reset()
	if code := run([]string{"record", "-lab", lab}, &out); code != 2 || !strings.Contains(out.String(), "dhe.pcap and tls.pcap both hold connections of dotnet to 8441") {
		t.Fatalf("two captures of a port: code %d: %s", code, out.String())
	}
}

// writeSYN writes a capture of one SYN from 10.0.0.2 to port 8441.
func writeSYN(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	w.WriteFileHeader(65535, layers.LinkTypeEthernet)
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP("10.0.0.2"), DstIP: net.ParseIP("10.0.0.9")}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 8441, Seq: 1, SYN: true}
	tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp)
	w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}, buf.Bytes())
}

func TestSteps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "8441.json")
	writeJSON(t, path, alertTranscript("dotnet", 40))
	var out bytes.Buffer
	if code := run([]string{"steps", path}, &out); code != 0 || out.String() != "conn0: c:alert2.40 close:prompt\n" {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

func TestCompareRuns(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	writeJSON(t, filepath.Join(a, "dotnet", "8441.json"), alertTranscript("dotnet", 40))
	writeJSON(t, filepath.Join(b, "dotnet", "8441.json"), alertTranscript("dotnet", 47))
	writeJSON(t, filepath.Join(a, "okhttp", "8441.json"), alertTranscript("okhttp", 40))
	writeJSON(t, filepath.Join(b, "okhttp", "8441.json"), alertTranscript("okhttp", 40))
	writeJSON(t, filepath.Join(a, "python", "8441.json"), alertTranscript("python", 40)) // only in a: skipped
	var out bytes.Buffer
	code := run([]string{"compare", a, b}, &out)
	if code != 1 || out.String() != "dotnet 8441 conn0 step0 want=c:alert2.40 got=c:alert2.47\n" {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

func TestLoadClientsIntervals(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("10.0.0.2 100\nend 200\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("10.0.0.2 300\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("10.0.0.6\n"), 0o644)
	// c ends in second 404 and chrome, sorted first, starts in 405 on the
	// same address: their slack overlaps, their seconds do not.
	os.WriteFile(filepath.Join(dir, "c.txt"), []byte("10.0.0.13 401\nend 404\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "chrome.txt"), []byte("10.0.0.13 405\nend 430\n"), 0o644)
	who, err := loadClients(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip   string
		at   int64
		want string
		ok   bool
	}{
		{"10.0.0.2", 150, "a", true},
		{"10.0.0.2", 99, "a", true}, // a second of slack each side
		{"10.0.0.2", 250, "", false},
		{"10.0.0.2", 5000, "b", true},
		{"10.0.0.6", 1, "app", true},
		{"10.0.0.13", 404, "c", true},
		{"10.0.0.13", 405, "chrome", true},
		{"10.0.0.13", 400, "c", true},
		{"10.0.0.9", 150, "", false},
	} {
		got, ok := who(c.ip, time.Unix(c.at, 0))
		if got != c.want || ok != c.ok {
			t.Errorf("who(%s, %d) = %q %v, want %q %v", c.ip, c.at, got, ok, c.want, c.ok)
		}
	}
}

func TestAlignOneShift(t *testing.T) {
	got := alignSteps([]string{"a", "b", "c", "d"}, []string{"a", "x", "b", "c", "d"})
	if want := []stepDiff{{Index: 1, Got: []string{"x"}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("diffs %+v, want %+v", got, want)
	}
}

func TestAlignReplace(t *testing.T) {
	got := alignSteps([]string{"a", "b", "c"}, []string{"a", "x", "c"})
	if want := []stepDiff{{Index: 1, Want: []string{"b"}, Got: []string{"x"}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("diffs %+v, want %+v", got, want)
	}
}

func TestAlignEqual(t *testing.T) {
	if got := alignSteps([]string{"a", "b"}, []string{"a", "b"}); len(got) != 0 {
		t.Errorf("diffs %+v", got)
	}
}

func TestSameStep(t *testing.T) {
	tests := []struct {
		name      string
		want, got string
		same      bool
	}{
		{name: "equal", want: "close:fin", got: "close:fin", same: true},
		{name: "within two seconds", want: "close:fin idle=15s", got: "close:fin idle=17s", same: true},
		{name: "beyond two seconds", want: "close:fin idle=15s", got: "close:fin idle=18s"},
		{name: "within a twentieth", want: "close:fin idle=300s", got: "close:fin idle=288s", same: true},
		{name: "beyond a twentieth", want: "close:fin idle=300s", got: "close:fin idle=316s"},
		{name: "every time counts", want: "tcp:keepalive after=45s every=45s", got: "tcp:keepalive after=45s every=10s"},
		{name: "keep-alive an eighth late", want: "tcp:keepalive after=46s every=46s", got: "tcp:keepalive after=50s every=46s", same: true},
		{name: "keep-alive too late", want: "tcp:keepalive after=46s every=46s", got: "tcp:keepalive after=52s every=46s"},
		{name: "another close", want: "close:fin idle=60s", got: "close:close_notify idle=60s"},
		{name: "gap between PINGs", want: "c:ping n=2 idle=58s gap=59s p=zero", got: "c:ping n=2 idle=59s gap=60s p=zero", same: true},
		{name: "a time only one has", want: "close:fin idle=60s", got: "close:fin"},
		{name: "a caller's value", want: "c:hf idx=1", got: "c:hf idx=2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sameStep(tt.want, tt.got); got != tt.same {
				t.Errorf("sameStep(%q, %q) = %v, want %v", tt.want, tt.got, got, tt.same)
			}
		})
	}
}

func TestAlignMissingConnection(t *testing.T) {
	got := alignSteps([]string{"a", "b"}, nil)
	if want := []stepDiff{{Index: 0, Want: []string{"a", "b"}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("diffs %+v, want %+v", got, want)
	}
}

func TestRefsBrowserTier(t *testing.T) {
	lab := newLab(t, `{"dotnet": {"ci": "dotnet"}, "chrome": {"browser": "chrome"}}`)
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "chrome", "8441.json"), alertTranscript("chrome", 40))
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "wiredin-chrome", "8441.json"), alertTranscript("wiredin-chrome", 47))
	var out bytes.Buffer
	if code := run([]string{"golden", "-lab", lab, "-tier", "browser"}, &out); code != 0 {
		t.Fatalf("golden: code %d: %s", code, out.String())
	}
	out.Reset()
	code := run([]string{"diff", "-lab", lab, "-tier", "browser"}, &out)
	if code != 1 || out.String() != "wiredin-chrome 8441 conn0 step0 want=c:alert2.40 got=c:alert2.47\n" {
		t.Fatalf("diff: code %d, output %q", code, out.String())
	}
}

func TestDiffPrefix(t *testing.T) {
	lab := newLab(t, `{"prowlarr": {"app": "prowlarr-app"}}`)
	writeJSON(t, filepath.Join(lab, "..", "golden", "prowlarr-app", "8441.json"), alertTranscript("prowlarr-app", 40))
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "impersonate-prowlarr", "8441.json"), alertTranscript("impersonate-prowlarr", 71))
	var out bytes.Buffer
	code := run([]string{"diff", "-lab", lab, "-tier", "app", "-prefix", "impersonate-"}, &out)
	if code != 1 || out.String() != "impersonate-prowlarr 8441 conn0 step0 want=c:alert2.40 got=c:alert2.71\n" {
		t.Fatalf("diff: code %d, output %q", code, out.String())
	}
}

func TestUnknownTier(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	var out bytes.Buffer
	if code := run([]string{"diff", "-lab", lab, "-tier", "app"}, &out); code != 2 {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

func httpConn(sni string, port int, at time.Time, how string) transcript.HTTPConn {
	return transcript.HTTPConn{Port: port, SNI: sni, Offered: []string{"http/1.1"}, ALPN: "http/1.1", Accepted: at,
		Requests: []transcript.H1Request{{Head: "GET / HTTP/1.1\r\nHost: " + sni + "\r\n\r\n"}},
		Close:    transcript.HTTPClose{How: how}}
}

func TestRecordHTTP(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	res := filepath.Join(lab, "results")
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// Numbered by handshake, the second connection was accepted first.
	writeJSON(t, filepath.Join(res, "http", "http-dotnet.lab-8477-1.json"), httpConn("http-dotnet.lab", 8477, t0.Add(time.Second), "fin"))
	writeJSON(t, filepath.Join(res, "http", "http-dotnet.lab-8477-2.json"), httpConn("http-dotnet.lab", 8477, t0, "reset"))
	writeJSON(t, filepath.Join(res, "http", "other.lab-8477-1.json"), httpConn("other.lab", 8477, t0, "fin"))
	// A page load ending at t0-1s, and a connection accepted during it that
	// carried a request, as Chrome fetches on a spare one.
	page := httpConn("http-dotnet.lab", 8477, t0.Add(-2*time.Second), "server")
	page.Page, page.Close.At = true, 1000
	writeJSON(t, filepath.Join(res, "http", "http-dotnet.lab-8477-3.json"), page)
	writeJSON(t, filepath.Join(res, "http", "http-dotnet.lab-8477-4.json"), httpConn("http-dotnet.lab", 8477, t0.Add(-1500*time.Millisecond), "error"))
	spare := httpConn("http-dotnet.lab", 8477, t0.Add(2*time.Second), "fin")
	spare.Requests = nil
	writeJSON(t, filepath.Join(res, "http", "http-dotnet.lab-8477-5.json"), spare)
	writeJSON(t, filepath.Join(res, "transcripts", "dotnet", "http", "8470.json"), transcript.HTTPTranscript{}) // stale
	var out bytes.Buffer
	if code := run([]string{"record", "-layer", "http", "-lab", lab}, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if want := "6 records: 1 transcripts, 1 browser page loads, 1 connections from unknown clients\n1 connections that carried no request\n"; out.String() != want {
		t.Errorf("output %q, want %q", out.String(), want)
	}
	if _, err := os.Stat(filepath.Join(res, "transcripts", "dotnet", "http", "8470.json")); !os.IsNotExist(err) {
		t.Errorf("stale transcript kept: %v", err)
	}
	out.Reset()
	if code := run([]string{"steps", "-layer", "http", filepath.Join(res, "transcripts", "dotnet", "http", "8477.json")}, &out); code != 0 {
		t.Fatalf("steps: code %d: %s", code, out.String())
	}
	want := "conn0: alpn:http/1.1 c:h1 GET / HTTP/1.1 c:h1h Host: * close:error\n" +
		"conn1: alpn:http/1.1 c:h1 GET / HTTP/1.1 c:h1h Host: * close:reset\n" +
		"conn2: alpn:http/1.1 c:h1 GET / HTTP/1.1 c:h1h Host: * close:fin\n"
	if out.String() != want {
		t.Errorf("steps %q, want %q", out.String(), want)
	}
}

func TestHTTPGoldenAndDiff(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	tr := func(client, how string) transcript.HTTPTranscript {
		return transcript.HTTPTranscript{Client: client, Port: 8477, Conns: []transcript.HTTPConn{httpConn("http-"+client+".lab", 8477, time.Time{}, how)}}
	}
	tlsGolden := filepath.Join(lab, "..", "golden", "dotnet", "8441.json")
	writeJSON(t, tlsGolden, alertTranscript("dotnet", 40))
	writeJSON(t, filepath.Join(lab, "..", "golden", "dotnet", "http", "8476.json"), tr("dotnet", "fin")) // no longer captured
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "dotnet", "http", "8477.json"), tr("dotnet", "fin"))
	writeJSON(t, filepath.Join(lab, "results", "transcripts", "wiredin-dotnet", "http", "8477.json"), tr("wiredin-dotnet", "reset"))
	var out bytes.Buffer
	if code := run([]string{"golden", "-layer", "http", "-lab", lab, "-tier", "ci"}, &out); code != 0 {
		t.Fatalf("golden: code %d: %s", code, out.String())
	}
	if _, err := os.Stat(tlsGolden); err != nil {
		t.Errorf("TLS golden: %v", err)
	}
	if _, err := os.Stat(filepath.Join(lab, "..", "golden", "dotnet", "http", "8476.json")); !os.IsNotExist(err) {
		t.Errorf("stale HTTP golden kept: %v", err)
	}
	out.Reset()
	code := run([]string{"diff", "-layer", "http", "-lab", lab, "-tier", "ci"}, &out)
	if want := "wiredin-dotnet 8477 conn0 step3 want=close:fin got=close:reset\n"; code != 1 || out.String() != want {
		t.Fatalf("diff: code %d, output %q, want %q", code, out.String(), want)
	}
	out.Reset()
	if code := run([]string{"diff", "-layer", "http", "-lab", lab, "-tier", "ci", "-prefix", ""}, &out); code != 0 {
		t.Fatalf("reference against its golden: code %d, output %q", code, out.String())
	}
}

func TestCompareHTTPRuns(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	conn := func(how string) transcript.HTTPTranscript {
		return transcript.HTTPTranscript{Client: "curl", Port: 8477, Conns: []transcript.HTTPConn{httpConn("http-curl.lab", 8477, time.Time{}, how)}}
	}
	writeJSON(t, filepath.Join(a, "curl", "8441.json"), alertTranscript("curl", 40))
	writeJSON(t, filepath.Join(b, "curl", "8441.json"), alertTranscript("curl", 47)) // TLS: not compared
	writeJSON(t, filepath.Join(a, "curl", "http", "8477.json"), conn("fin"))
	writeJSON(t, filepath.Join(b, "curl", "http", "8477.json"), conn("close_notify"))
	var out bytes.Buffer
	code := run([]string{"compare", "-layer", "http", a, b}, &out)
	if want := "curl 8477 conn0 step3 want=close:fin got=close:close_notify\n"; code != 1 || out.String() != want {
		t.Fatalf("code %d, output %q, want %q", code, out.String(), want)
	}
}

func TestUnknownLayer(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"diff", "-layer", "quic"}, &out); code != 2 {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

// TestHTTPDiffOptionalSteps checks that write steps are checked only where
// the golden has them.
func TestHTTPDiffOptionalSteps(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	// Each request head goes out in two records, in writes as given.
	tr := func(client string, writes []int) transcript.HTTPTranscript {
		c := httpConn("http-"+client+".lab", 8477, time.Time{}, "fin")
		if writes != nil {
			c.Records, c.Writes = []int{10, len(c.Requests[0].Head) - 10}, writes
		}
		return transcript.HTTPTranscript{Client: client, Port: 8477, Conns: []transcript.HTTPConn{c}}
	}
	golden := filepath.Join(lab, "..", "golden", "dotnet", "http", "8477.json")
	got := filepath.Join(lab, "results", "transcripts", "wiredin-dotnet", "http", "8477.json")
	tests := []struct {
		name       string
		want, got  transcript.HTTPTranscript
		code       int
		wantOutput string
	}{
		{name: "golden without writes", want: tr("dotnet", nil), got: tr("wiredin-dotnet", []int{1, 1})},
		{name: "same writes", want: tr("dotnet", []int{2}), got: tr("wiredin-dotnet", []int{2})},
		{
			name: "other writes", want: tr("dotnet", []int{2}), got: tr("wiredin-dotnet", []int{1, 1}), code: 1,
			wantOutput: "wiredin-dotnet 8477 conn0 step3 want=c:w[~ head] got=c:w[~],c:w[head]\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeJSON(t, golden, tt.want)
			writeJSON(t, got, tt.got)
			var out bytes.Buffer
			if code := run([]string{"diff", "-layer", "http", "-lab", lab, "-tier", "ci"}, &out); code != tt.code || out.String() != tt.wantOutput {
				t.Fatalf("diff: code %d, output %q; want %d, %q", code, out.String(), tt.code, tt.wantOutput)
			}
		})
	}
}
