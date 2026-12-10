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

func TestDiffMissingClientTranscript(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	writeJSON(t, filepath.Join(lab, "..", "golden", "dotnet", "8441.json"), alertTranscript("dotnet", 40))
	var out bytes.Buffer
	if code := run([]string{"diff", "-lab", lab, "-tier", "ci"}, &out); code != 1 || !strings.Contains(out.String(), "wiredin-dotnet 8441 conn0 step0 want=c:alert2.40,close:prompt got=\n") {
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
	f, err := os.Create(filepath.Join(res, "pcap", "tls.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	w.WriteFileHeader(65535, layers.LinkTypeEthernet)
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP("10.0.0.2"), DstIP: net.ParseIP("10.0.0.9")}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 8441, Seq: 1, SYN: true}
	tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp)
	w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}, buf.Bytes())
	f.Close()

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
