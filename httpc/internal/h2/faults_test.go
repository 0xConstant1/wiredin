package h2

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/0xConstant1/wiredin"
)

// rawFrame is one frame of a fault. onStream puts it on the request's stream.
type rawFrame struct {
	typ      http2.FrameType
	flags    http2.Flags
	onStream bool
	payload  string
}

// _faults are the lab's (conformance/lab/httpprobe/faults.go).
var _faults = map[string][]rawFrame{
	"ping-size":        {{typ: http2.FramePing, payload: strings.Repeat("\x00", 7)}},
	"settings-ack-len": {{typ: http2.FrameSettings, flags: http2.FlagSettingsAck, payload: "\x00\x00\x00\x00\x00\x00"}},
	"data-too-large":   {{typ: http2.FrameData, onStream: true, payload: strings.Repeat("\x00", 1<<14+1)}},
	"headers-too-large": {{
		typ: http2.FrameHeaders, flags: http2.FlagHeadersEndHeaders, onStream: true,
		payload: strings.Repeat("\x00", 1<<14+1),
	}},
	"data-stream-0":      {{typ: http2.FrameData, payload: "ok\n"}},
	"headers-stream-0":   {{typ: http2.FrameHeaders, flags: http2.FlagHeadersEndHeaders, payload: "\x00\x01x\x01y"}},
	"settings-on-stream": {{typ: http2.FrameSettings, onStream: true, payload: "\x00\x03\x00\x00\x00\x00"}},
	"ping-on-stream":     {{typ: http2.FramePing, onStream: true, payload: strings.Repeat("\x00", 8)}},
	"window-zero":        {{typ: http2.FrameWindowUpdate, payload: "\x00\x00\x00\x00"}},
	"data-padding":       {{typ: http2.FrameData, flags: http2.FlagDataPadded, onStream: true, payload: "\xc8\x00\x00"}},
	"continuation-alone": {{
		typ: http2.FrameContinuation, flags: http2.FlagContinuationEndHeaders, onStream: true,
		payload: "\x00\x01x\x01y",
	}},
	"headers-cut": {
		{typ: http2.FrameHeaders, flags: http2.FlagHeadersEndStream, onStream: true, payload: "\x00\x01x\x01y"},
		{typ: http2.FramePing, payload: strings.Repeat("\x00", 8)},
	},
	"hpack-index":            {trailers("\xff\xff\xff\x03")},
	"hpack-size":             {trailers("\x3f\xff\xff\xff\x07")},
	"hpack-truncated":        {trailers("\x00\x01x\x05y")},
	"settings-push-1":        {{typ: http2.FrameSettings, payload: "\x00\x02\x00\x00\x00\x01"}},
	"settings-push-2":        {{typ: http2.FrameSettings, payload: "\x00\x02\x00\x00\x00\x02"}},
	"settings-window":        {{typ: http2.FrameSettings, payload: "\x00\x04\x80\x00\x00\x00"}},
	"settings-max-frame":     {{typ: http2.FrameSettings, payload: "\x00\x05\x00\x00\x00\x01"}},
	"window-overflow":        {{typ: http2.FrameWindowUpdate, payload: "\x7f\xff\xff\xff"}},
	"stream-window-zero":     {{typ: http2.FrameWindowUpdate, onStream: true, payload: "\x00\x00\x00\x00"}},
	"stream-window-overflow": {{typ: http2.FrameWindowUpdate, onStream: true, payload: "\x7f\xff\xff\xff"}},
}

func trailers(block string) rawFrame {
	return rawFrame{
		typ: http2.FrameHeaders, flags: http2.FlagHeadersEndHeaders | http2.FlagHeadersEndStream,
		onStream: true, payload: block,
	}
}

// TestLabFaults answers a request, breaks one rule of HTTP/2 as the lab's port 8483 does,
// and checks each stack's GOAWAY, RST_STREAM and close against its client's capture.
func TestLabFaults(t *testing.T) {
	stacks := []struct{ stack, client string }{
		{stack: "chrome", client: "chrome"},
		{stack: "firefox", client: "firefox"},
		{stack: "okhttp4", client: "okhttp"},
		{stack: "okhttp5", client: "android-okhttp"},
		{stack: "curl", client: "curl"},
		{stack: "dotnet", client: "dotnet"},
		{stack: "dotnet6", client: "dotnet6"},
		{stack: "edge", client: "edge"},
		{stack: "chrome-android", client: "chrome-android"},
		{stack: "safari", client: "safari"},
	}
	for _, s := range stacks {
		want := goldenFaults(t, s.client)
		for name, frames := range _faults {
			t.Run(s.client+"/"+name, func(t *testing.T) {
				w, ok := want[name]
				if !ok {
					t.Fatal("the capture has no such fault")
				}
				if got := faultReaction(t, labStack(t, s.stack), frames); !slices.Equal(got, w) {
					t.Errorf("reaction %q, want %q", got, w)
				}
			})
		}
	}
}

// faultReaction returns what a client on stack does about frames, sent on a stream whose
// response is under way: its GOAWAY and RST_STREAMs, and "closed" when it hung up.
func faultReaction(t *testing.T, stack wiredin.H2Stack, frames []rawFrame) []string {
	tc := newTestConn(t, stack, time.Minute)
	rt := tc.start(context.Background(), get("/"))
	tc.s.until(http2.FrameSettings)
	tc.s.check(tc.s.fr.WriteSettings())
	id := tc.s.until(http2.FrameHeaders).id
	tc.s.headers(id, false, ":status", "200")
	r := await(t, rt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.resp.Body.Close()
	for _, f := range frames {
		on := uint32(0)
		if f.onStream {
			on = id
		}
		// The pipe has no buffer, and a client that hangs up leaves the rest unread.
		_ = tc.s.fr.WriteRawFrame(f.typ, f.flags, on, []byte(f.payload))
	}
	marker := [8]byte{1, 2, 3}
	_ = tc.s.fr.WritePing(false, marker)
	var got []string
	for {
		f := tc.s.next()
		switch {
		case f.err != nil:
			return append(got, "closed")
		case f.typ == http2.FramePing && f.flags.Has(http2.FlagPingAck):
			return got
		case f.typ == http2.FrameGoAway:
			got = append(got, fmt.Sprintf("GOAWAY %v %q", f.code, f.debug))
			if stack.GoAway.ErrorLinger > 0 { // the client leaves the close to the server
				return append(got, "closed")
			}
		case f.typ == http2.FrameRSTStream:
			got = append(got, fmt.Sprintf("RST_STREAM %v", f.code))
		}
	}
}

// goldenFaults returns the reaction to each fault in client's capture of port 8483.
func goldenFaults(t *testing.T, client string) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "golden", client,
		"http", "8483.json"))
	if err != nil {
		t.Fatal(err)
	}
	var capture struct{ Conns []goldenConn }
	if err := json.Unmarshal(b, &capture); err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]string)
	for i, c := range capture.Conns {
		name := ""
		for _, f := range c.Frames {
			switch f.Type {
			case "HEADERS":
				for _, h := range f.Fields {
					if fault, ok := strings.CutPrefix(h.Value, "/err/"); ok && h.Name == ":path" {
						name = fault
						out[name] = nil
					}
				}
			case "GOAWAY":
				// Else its goodbye, but for Safari's, which answers some faults so.
				if f.Error != "NO_ERROR" || client == "safari" {
					out[name] = append(out[name], fmt.Sprintf("GOAWAY %s %q", f.Error, f.Debug))
				}
			case "RST_STREAM":
				out[name] = append(out[name], "RST_STREAM "+f.Error)
			}
		}
		// A connection the client did not leave over the fault served the next request, unless
		// it was the last.
		if i < len(capture.Conns)-1 || slices.ContainsFunc(out[name], func(s string) bool {
			return strings.HasPrefix(s, "GOAWAY")
		}) || strings.HasPrefix(client, "dotnet") {
			out[name] = append(out[name], "closed")
		}
	}
	return out
}
