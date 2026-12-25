package h2

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// goldenConn is the part of a conformance lab capture (transcript.HTTPConn) this test reads.
type goldenConn struct {
	Frames []struct {
		Type     string `json:"type"`
		Flags    uint8  `json:"flags"`
		Stream   uint32 `json:"stream"`
		Settings []struct {
			ID    uint16 `json:"id"`
			Value uint32 `json:"value"`
		} `json:"settings"`
		Increment uint32 `json:"increment"`
		Priority  *struct {
			Dep       uint32 `json:"dep"`
			Exclusive bool   `json:"exclusive"`
			Weight    uint8  `json:"weight"`
		} `json:"priority"`
		Fields []struct {
			Rep   string `json:"rep"`
			Index int    `json:"index"`
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"fields"`
		Error string `json:"error"` // a GOAWAY's code
		Debug string `json:"debug"`
	} `json:"frames"`
}

// labStack returns the HTTP/2 stack of a preset or, for a client without one, of the named
// HTTP stack.
func labStack(t *testing.T, name string) wiredin.H2Stack {
	t.Helper()
	if s, ok := wiredin.HTTPStackByName(name); ok {
		return *s.H2
	}
	p, err := wiredin.Preset(name)
	if err != nil {
		t.Fatal(err)
	}
	return *p.HTTP.H2
}

// TestLabGoAway checks the GOAWAY each browser's and curl's stack writes against its client's capture
// on the lab's ports 8474 (a 5-octet SETTINGS after the request) and 8475 (a PUSH_PROMISE
// on the request's stream): the code and the debug data, byte for byte.
func TestLabGoAway(t *testing.T) {
	probes := []struct {
		port    string
		provoke func(s *fakeServer, id uint32)
	}{
		{
			port: "8474",
			provoke: func(s *fakeServer, _ uint32) {
				s.check(s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5)))
			},
		},
		{
			port: "8475",
			provoke: func(s *fakeServer, id uint32) {
				s.check(s.fr.WritePushPromise(http2.PushPromiseParam{
					StreamID:  id,
					PromiseID: 2,
					BlockFragment: s.block(":method", "GET", ":scheme", "https",
						":authority", _authority, ":path", "/pushed"),
					EndHeaders: true,
				}))
			},
		},
	}
	stacks := []struct{ stack, client string }{
		{stack: "chrome-158", client: "chrome"},
		{stack: "firefox-161", client: "firefox"},
		{stack: "curl", client: "curl"},
		{stack: "edge-158", client: "edge"},
		{stack: "chrome-android", client: "chrome-android"},
		{stack: "safari-26", client: "safari"},
	}
	for _, p := range stacks {
		for _, probe := range probes {
			t.Run(p.stack+"/"+probe.port, func(t *testing.T) {
				want := goldenGoAway(t, filepath.Join("..", "..", "..", "conformance", "golden",
					p.client, "http", probe.port+".json"))
				tc := newTestConn(t, labStack(t, p.stack), time.Minute)
				rt := tc.start(context.Background(), get("/api?t=caps"))
				tc.s.until(http2.FrameSettings)
				tc.s.check(tc.s.fr.WriteSettings(
					http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}))
				probe.provoke(tc.s, tc.s.until(http2.FrameHeaders).id)
				f := tc.s.until(http2.FrameGoAway)
				if got := fmt.Sprintf("%v %q", f.code, f.debug); got != want {
					t.Errorf("GOAWAY = %s, want %s", got, want)
				}
				tc.s.nc.Close() // curl's request waits for it
				if _, ok := errors.AsType[*wire.ConnError](await(t, rt).err); !ok {
					t.Error("the request did not fail with a ConnError")
				}
			})
		}
	}
}

// goldenGoAway describes the capture's first client GOAWAY as its code and quoted debug
// data.
func goldenGoAway(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var capture struct{ Conns []goldenConn }
	if err := json.Unmarshal(b, &capture); err != nil {
		t.Fatal(err)
	}
	if len(capture.Conns) == 0 {
		t.Fatalf("%s holds no connection", path)
	}
	for _, f := range capture.Conns[0].Frames {
		if f.Type == "GOAWAY" {
			return fmt.Sprintf("%s %q", f.Error, f.Debug)
		}
	}
	t.Fatalf("%s's first connection has no GOAWAY", path)
	return ""
}

// TestLabFirstFlight checks each measured stack's first flight against its client's
// capture on the lab's port 8470: the frames up to the first request's HEADERS, field by
// field with each one's HPACK representation. The client's SETTINGS ACK is left out: where
// it falls depends on when the server's SETTINGS arrive.
func TestLabFirstFlight(t *testing.T) {
	const headlessChrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"HeadlessChrome/159.0.0.0 Safari/537.36"
	tests := []struct {
		stack     string
		client    string // the capture's directory under conformance/golden
		authority string
		caller    []wiredin.HeaderField
	}{
		{
			stack:     "dotnet",
			client:    "dotnet",
			authority: "http-dotnet.lab:8470",
			caller:    fields("User-Agent", "lab/dotnet/h2"),
		},
		{
			stack:     "dotnet-6",
			client:    "dotnet6",
			authority: "http-dotnet6.lab:8470",
			caller:    fields("User-Agent", "lab/dotnet/h2"),
		},
		{
			stack:     "okhttp-jvm",
			client:    "okhttp",
			authority: "http-okhttp.lab:8470",
			caller:    fields("User-Agent", "lab/okhttp/h2"),
		},
		{
			stack:     "android-16",
			client:    "android-okhttp",
			authority: "http-android-okhttp.lab:8470",
		},
		{
			stack:     "chrome-158",
			client:    "chrome",
			authority: "http-chrome.lab:8470",
			// The lab's Chrome is headless; a caller's User-Agent takes the pinned one's place.
			caller: fields("Referer", "https://http-chrome.lab:8470/lab/page",
				"User-Agent", headlessChrome),
		},
		{
			stack:     "firefox-161",
			client:    "firefox",
			authority: "http-firefox.lab:8470",
			caller:    fields("Referer", "https://http-firefox.lab:8470/lab/page"),
		},
		{
			stack:     "chrome-nav",
			client:    "chrome-nav",
			authority: "http-chrome-nav.lab:8470",
			caller:    fields("User-Agent", headlessChrome),
		},
		{
			stack:     "firefox-nav",
			client:    "firefox-nav",
			authority: "http-firefox-nav.lab:8470",
		},
		{
			stack:     "edge",
			client:    "edge",
			authority: "http-edge.lab:8470",
			caller:    fields("Referer", "https://http-edge.lab:8470/lab/page"),
		},
		{
			stack:     "chrome-android",
			client:    "chrome-android",
			authority: "http-chrome-android.lab:8470",
			caller:    fields("Referer", "https://http-chrome-android.lab:8470/lab/page"),
		},
		{
			stack:     "safari",
			client:    "safari",
			authority: "http-safari.lab:8470",
			caller:    fields("Referer", "https://http-safari.lab:8470/lab/page"),
		},
		{
			stack:     "curl",
			client:    "curl",
			authority: "http-curl.lab:8470",
			caller:    fields("User-Agent", "lab/curl/h2"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.stack, func(t *testing.T) {
			h := newHarness(t, labStack(t, tt.stack))
			req := get("/api?t=caps")
			req.Authority = tt.authority
			req.Header = tt.caller
			h.run(openReq(req), wait(_startGrace), tickNow())
			assertLines(t, "first flight", machineFlight(t, h.raw),
				goldenFlight(t, filepath.Join("..", "..", "..", "conformance", "golden",
					tt.client, "http", "8470.json")))
		})
	}
}

// goldenFlight describes the capture's first connection up to its first HEADERS.
func goldenFlight(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var capture struct{ Conns []goldenConn }
	if err := json.Unmarshal(b, &capture); err != nil {
		t.Fatal(err)
	}
	if len(capture.Conns) == 0 {
		t.Fatalf("%s holds no connection", path)
	}
	var lines []string
	for _, f := range capture.Conns[0].Frames {
		switch f.Type {
		case "SETTINGS":
			if f.Flags&uint8(flagAck) != 0 {
				continue
			}
			s := make([]wiredin.H2Setting, 0, len(f.Settings))
			for _, st := range f.Settings {
				s = append(s, wiredin.H2Setting{ID: wiredin.H2SettingID(st.ID), Value: st.Value})
			}
			lines = append(lines, describeSettingList(s))
		case "WINDOW_UPDATE":
			lines = append(lines, fmt.Sprintf("WINDOW_UPDATE %d +%d", f.Stream, f.Increment))
		case "HEADERS":
			line := fmt.Sprintf("HEADERS %d flags=%#x", f.Stream, f.Flags)
			if p := f.Priority; p != nil {
				line += fmt.Sprintf(" dep=%d w=%d", p.Dep, p.Weight)
				if p.Exclusive {
					line += " excl"
				}
			}
			lines = append(lines, line)
			for _, fd := range f.Fields {
				lines = append(lines,
					fmt.Sprintf("  %s %d %s=%s", fd.Rep, fd.Index, fd.Name, fd.Value))
			}
			return lines
		default:
			lines = append(lines, f.Type)
		}
	}
	return lines
}

// machineFlight describes the machine's writes the way goldenFlight describes a capture.
func machineFlight(t *testing.T, writes [][]byte) []string {
	t.Helper()
	dec := hpack.NewDecoder(4096, nil)
	var lines []string
	for i, w := range writes {
		if i == 0 {
			w = w[len(_clientPreface):]
		}
		frames, err := readFrames(w)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range frames {
			switch f.typ {
			case frameSettings:
				var s []wiredin.H2Setting
				for p := f.payload; len(p) >= 6; p = p[6:] {
					s = append(s, wiredin.H2Setting{
						ID:    wiredin.H2SettingID(binary.BigEndian.Uint16(p)),
						Value: binary.BigEndian.Uint32(p[2:]),
					})
				}
				lines = append(lines, describeSettingList(s))
			case frameWindowUpdate:
				lines = append(lines, fmt.Sprintf("WINDOW_UPDATE %d +%d", f.id,
					binary.BigEndian.Uint32(f.payload)))
			case frameHeaders:
				line := fmt.Sprintf("HEADERS %d flags=%#x", f.id, f.flags)
				if f.flags&flagPriority != 0 {
					line += " " + describePriority(f.payload[:_priorityLen])
				}
				lines = append(lines, line)
				lines = append(lines, describeReps(t, dec, f)...)
				return lines
			default:
				lines = append(lines, fmt.Sprintf("frame type %d", f.typ))
			}
		}
	}
	return lines
}

func describeSettingList(s []wiredin.H2Setting) string {
	out := "SETTINGS"
	for _, st := range s {
		out += fmt.Sprintf(" %#x=%d", uint16(st.ID), st.Value)
	}
	return out
}

// describeReps walks a HEADERS frame's block (RFC 7541 6) for each field's representation
// and table index, and pairs them with the decoded fields.
func describeReps(t *testing.T, dec *hpack.Decoder, f frame) []string {
	t.Helper()
	block := f.payload
	if f.flags&flagPriority != 0 {
		block = block[_priorityLen:]
	}
	fields, err := dec.DecodeFull(block)
	if err != nil {
		t.Fatal(err)
	}
	var reps []string
	for b := block; len(b) > 0; {
		var (
			rep    string
			prefix uint
		)
		switch {
		case b[0]&0x80 != 0:
			rep, prefix = "indexed", 7
		case b[0]&0xc0 == 0x40:
			rep, prefix = "incremental", 6
		case b[0]&0xe0 == 0x20:
			rep, prefix = "size_update", 5
		case b[0]&0xf0 == 0x10:
			rep, prefix = "never", 4
		default:
			rep, prefix = "without", 4
		}
		index, n := hpackInt(b, prefix)
		if n == 0 {
			t.Fatalf("truncated block %x", block)
		}
		b = b[n:]
		if rep == "indexed" || rep == "size_update" {
			reps = append(reps, fmt.Sprintf("%s %d", rep, index))
			continue
		}
		if index == 0 {
			b = skipString(t, b)
		}
		b = skipString(t, b)
		reps = append(reps, fmt.Sprintf("%s %d", rep, index))
	}
	if len(reps) != len(fields) {
		t.Fatalf("%d representations for %d fields in %x", len(reps), len(fields), block)
	}
	lines := make([]string, 0, len(fields))
	for i, fd := range fields {
		lines = append(lines, fmt.Sprintf("  %s %s=%s", reps[i], fd.Name, fd.Value))
	}
	return lines
}

func skipString(t *testing.T, b []byte) []byte {
	t.Helper()
	n, k := hpackInt(b, 7)
	if k == 0 || uint64(len(b)-k) < n {
		t.Fatalf("truncated string in %x", b)
	}
	return b[k+int(n):]
}
