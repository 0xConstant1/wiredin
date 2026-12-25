package transcript

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

func cframe(sb int64, f H2Frame) ClientFrame { return ClientFrame{ServerBytes: sb, H2Frame: f} }

func sframe(end int64, f H2Frame) ServerFrame { return ServerFrame{End: end, H2Frame: f} }

func TestNormalizeHTTP(t *testing.T) {
	serverSettings := sframe(15, H2Frame{Type: "SETTINGS", Len: 6, Settings: []H2Setting{{ID: 3, Value: 100}}})
	get := H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x1 | 0x4 | 0x20, Priority: &H2Priority{Dep: 0, Exclusive: true, Weight: 255},
		Fields: []HPACKField{
			{Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"},
			{Rep: RepIncremental, Index: 1, Name: ":authority", Value: "probe.lab", HuffmanValue: true},
			{Rep: RepIndexed, Index: 7, Name: ":scheme", Value: "https"},
			{Rep: RepWithout, Index: 4, Name: ":path", Value: "/a"},
			{Rep: RepNever, Name: "x-secret", Value: "s", HuffmanName: true, HuffmanValue: true},
			{Rep: RepIncremental, Index: 58, Name: "user-agent", Value: "client/1.0"},
		}}
	data := func(end int64, stream uint32) ServerFrame {
		return sframe(end, H2Frame{Type: "DATA", Stream: stream, Len: 16000})
	}
	tests := []struct {
		name string
		give HTTPConn
		want []string
	}{
		{
			name: "preface and a GET",
			give: HTTPConn{
				Offered: []string{"h2", "http/1.1"}, ALPN: "h2",
				Server: []ServerFrame{serverSettings},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "SETTINGS", Len: 30, Settings: []H2Setting{
						{ID: 1, Value: 65536}, {ID: 2, Value: 0}, {ID: 4, Value: 6291456}, {ID: 6, Value: 262144}, {ID: 0x3a3a, Value: 77},
					}}),
					cframe(15, H2Frame{Type: "WINDOW_UPDATE", Len: 4, Increment: 15663105}),
					cframe(15, H2Frame{Type: "PRIORITY", Stream: 3, Len: 5, Priority: &H2Priority{Dep: 0, Weight: 200}}),
					cframe(15, get),
					cframe(15, H2Frame{Type: "SETTINGS", Flags: 0x1}),
				},
				Close: HTTPClose{How: "close_notify", Idle: 30},
			},
			want: []string{
				"alpn:h2,http/1.1",
				"s:settings 3=100",
				"c:settings 1=65536,2=0,4=6291456,6=262144,grease",
				"c:wu s0 +15663105",
				"c:priority s3 dep=0 w=200",
				"c:headers s1 end_stream end_headers dep=0 w=255 excl",
				"c:hf idx:2 :method=GET",
				"c:hf inc:1 :authority=* h=v",
				"c:hf idx:7 :scheme=https",
				"c:hf noidx:4 :path=/a",
				"c:hf never x-secret=s h=nv",
				"c:hf inc:58 user-agent=*",
				"close:close_notify",
			},
		},
		{
			name: "requests before the server's late SETTINGS",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings},
				Frames: []ClientFrame{
					cframe(0, H2Frame{Type: "SETTINGS", Settings: []H2Setting{{ID: 2, Value: 0}}}),
					cframe(0, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
				},
				Close: HTTPClose{How: "fin"},
			},
			want: []string{"alpn:-", "c:settings 2=0", "c:headers s1 end_stream end_headers", "s:settings 3=100", "close:fin"},
		},
		{
			name: "requests after the server's late SETTINGS",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings},
				Frames: []ClientFrame{
					cframe(0, H2Frame{Type: "SETTINGS", Settings: []H2Setting{{ID: 2, Value: 0}}}),
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
				},
				Close: HTTPClose{How: "fin"},
			},
			want: []string{"alpn:-", "c:settings 2=0", "s:settings 3=100", "c:headers s1 end_stream end_headers", "close:fin"},
		},
		{
			// A 60000-octet stream window refilled with 32000 octets, then
			// 70000, more than the window holds; the connection window
			// refilled once; three PINGs counting down. Only the next
			// request ends the run.
			name: "window updates and pings collapse per run",
			give: HTTPConn{
				Server: []ServerFrame{
					serverSettings,
					sframe(100, H2Frame{Type: "HEADERS", Stream: 1, Len: 10}),
					data(20000, 1), data(40000, 1), data(60000, 1), data(80000, 1),
				},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "SETTINGS", Settings: []H2Setting{{ID: 4, Value: 60000}}}),
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					{At: 10, ServerBytes: 20000, H2Frame: H2Frame{Type: "PING", Ping: "ffffffffffffffff"}},
					{At: 12, ServerBytes: 40000, H2Frame: H2Frame{Type: "PING", Ping: "fffffffffffffffe"}},
					cframe(40000, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 32000}),
					cframe(40000, H2Frame{Type: "SETTINGS", Flags: 0x1}),
					cframe(80000, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 70000}),
					cframe(80000, H2Frame{Type: "WINDOW_UPDATE", Stream: 0, Increment: 64000}),
					{At: 300, ServerBytes: 80000, H2Frame: H2Frame{Type: "PING", Ping: "fffffffffffffffd"}},
					cframe(80000, H2Frame{Type: "HEADERS", Stream: 3, Flags: 0x5}),
				},
				Close: HTTPClose{How: "close_notify", Idle: 89600},
			},
			want: []string{
				"alpn:-",
				"s:settings 3=100",
				"c:settings 4=60000",
				"c:headers s1 end_stream end_headers",
				"c:wu s0 used=100%",
				"c:wu s1 used=50% grow",
				"c:ping n=3 gap=<1s p=down",
				"c:headers s3 end_stream end_headers",
				"close:close_notify idle=90s",
			},
		},
		{
			// curl raises each stream's window to 10 MiB as it opens it, in
			// two updates that race the response; here the first beats a
			// 3-octet response and the second does not.
			name: "window raises before the first DATA",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings, sframe(40, H2Frame{Type: "DATA", Stream: 1, Len: 3, Flags: 0x1})},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "SETTINGS", Settings: []H2Setting{{ID: 4, Value: 65536}}}),
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					cframe(15, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 10420224}),
					cframe(40, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 10420224}),
				},
			},
			want: []string{"alpn:-", "s:settings 3=100", "c:settings 4=65536", "c:headers s1 end_stream end_headers", "c:wu s1 +10420224", "c:wu s1 +10420224", "close:none"},
		},
		{
			name: "window raises after the first DATA",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings, sframe(40, H2Frame{Type: "DATA", Stream: 1, Len: 3, Flags: 0x1})},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "SETTINGS", Settings: []H2Setting{{ID: 4, Value: 65536}}}),
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					cframe(40, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 10420224}),
					cframe(40, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 10420224}),
				},
			},
			want: []string{"alpn:-", "s:settings 3=100", "c:settings 4=65536", "c:headers s1 end_stream end_headers", "c:wu s1 +10420224", "c:wu s1 +10420224", "close:none"},
		},
		{
			// After a refill, a larger update is the window growing with
			// the read rate, which varies, so it stays in the run.
			name: "growth after a refill",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings, data(20000, 1), data(40000, 1), data(60000, 1), data(80000, 1), data(100000, 1)},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					cframe(20000, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 8192}),
					cframe(40000, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 147454}),
				},
			},
			want: []string{"alpn:-", "s:settings 3=100", "c:headers s1 end_stream end_headers", "c:wu s1 used=10% grow", "close:none"},
		},
		{
			// The response fit in the window, so the refill was never needed,
			// and whether it beat END_STREAM followed the client's reader.
			name: "refill of a stream whose response fit its window",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings, data(20000, 1), data(40000, 1), data(60000, 1)},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					cframe(40000, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 32000}),
					cframe(40000, H2Frame{Type: "WINDOW_UPDATE", Stream: 0, Increment: 32000}),
				},
			},
			want: []string{"alpn:-", "s:settings 3=100", "c:headers s1 end_stream end_headers", "c:wu s0 used=50%", "close:none"},
		},
		{
			// Whether a window update for the refused stream leaves before
			// the client reads the RST_STREAM is a race; curl's does in
			// some runs and not in others.
			name: "updates on a reset stream",
			give: HTTPConn{
				Server: []ServerFrame{serverSettings, sframe(30, H2Frame{Type: "RST_STREAM", Stream: 1, Error: "REFUSED_STREAM"})},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					cframe(15, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 10420224}),
					cframe(30, H2Frame{Type: "WINDOW_UPDATE", Stream: 1, Increment: 10420224}),
					cframe(30, H2Frame{Type: "GOAWAY", Error: "NO_ERROR"}),
				},
				Close: HTTPClose{How: "close_notify"},
			},
			want: []string{"alpn:-", "s:settings 3=100", "c:headers s1 end_stream end_headers", "s:rst s1 REFUSED_STREAM", "c:goaway last=0 NO_ERROR", "close:close_notify"},
		},
		{
			name: "server frames the client reacts to",
			give: HTTPConn{
				Server: []ServerFrame{
					serverSettings,
					sframe(30, H2Frame{Type: "RST_STREAM", Stream: 1, Error: "REFUSED_STREAM"}),
					sframe(60, H2Frame{Type: "PUSH_PROMISE", Stream: 3, Promised: 2}),
					sframe(90, H2Frame{Type: "SETTINGS", Len: 5}),
					sframe(120, H2Frame{Type: "GOAWAY", Last: 3, Error: "NO_ERROR"}),
				},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					cframe(30, H2Frame{Type: "HEADERS", Stream: 3, Flags: 0x5}),
					cframe(90, H2Frame{Type: "RST_STREAM", Stream: 2, Error: "CANCEL"}),
					cframe(120, H2Frame{Type: "GOAWAY", Last: 0, Error: "FRAME_SIZE_ERROR", Debug: "bad"}),
					cframe(120, H2Frame{Type: "UNKNOWN_FRAME_TYPE_10", Flags: 0x3, Len: 4}),
				},
				Close: HTTPClose{How: "server"},
			},
			want: []string{
				"alpn:-",
				"s:settings 3=100",
				"c:headers s1 end_stream end_headers",
				"s:rst s1 REFUSED_STREAM",
				"c:headers s3 end_stream end_headers",
				"s:push_promise s3 promised=2",
				"s:settings len=5",
				"c:rst s2 CANCEL",
				"s:goaway last=3 NO_ERROR",
				"c:goaway last=0 FRAME_SIZE_ERROR debug=\"bad\"",
				"c:unknown_frame_type_10 s0 flags=0x03 len=4",
				"close:server",
			},
		},
		{
			name: "fault and late body",
			give: HTTPConn{
				ALPN: "h2",
				Server: []ServerFrame{
					serverSettings,
					sframe(40, H2Frame{Type: "FAULT", Stream: 1, Fault: "hpack-index"}),
				},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x4}),
					{At: 500, ServerBytes: 15, H2Frame: H2Frame{Type: "DATA", Stream: 1, Len: 1000}},
					{At: 900, ServerBytes: 15, H2Frame: H2Frame{Type: "DATA", Stream: 1, Len: 24, Flags: 0x1}},
					cframe(40, H2Frame{Type: "GOAWAY", Error: "COMPRESSION_ERROR"}),
				},
				Close: HTTPClose{How: "fin"},
			},
			want: []string{
				"alpn:-",
				"s:settings 3=100",
				"c:headers s1 end_headers",
				"c:data s1 len=1000 late",
				"c:data s1 len=24 end_stream",
				"s:fault hpack-index",
				"c:goaway last=0 COMPRESSION_ERROR",
				"close:fin",
			},
		},
		{
			name: "idle PINGs and GOAWAY",
			give: HTTPConn{
				ALPN:   "h2",
				Server: []ServerFrame{serverSettings, {At: 60000, End: 32, H2Frame: H2Frame{Type: "PING", Flags: 0x1}}},
				Frames: []ClientFrame{
					cframe(15, H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x5}),
					{At: 58000, ServerBytes: 15, H2Frame: H2Frame{Type: "PING", Ping: "0000000000000000"}},
					{At: 118000, ServerBytes: 32, H2Frame: H2Frame{Type: "PING", Ping: "0000000000000000"}},
					{At: 170000, ServerBytes: 32, H2Frame: H2Frame{Type: "GOAWAY", Error: "NO_ERROR"}},
				},
				Close: HTTPClose{How: "close_notify", Idle: 1},
			},
			want: []string{
				"alpn:-",
				"s:settings 3=100",
				"c:headers s1 end_stream end_headers",
				"c:ping n=2 idle=58s gap=60s p=zero",
				"c:goaway last=0 NO_ERROR idle=52s",
				"close:close_notify",
			},
		},
		{
			name: "HTTP/1.1 keep-alive",
			give: HTTPConn{
				Offered: []string{"http/1.1"}, ALPN: "http/1.1",
				Requests: []H1Request{
					{Head: "GET /a HTTP/1.1\r\nHost: probe.lab:8477\r\nUser-Agent: x\r\nAccept: */*\r\n\r\n"},
					{Head: "POST /b HTTP/1.1\r\nHost: probe.lab:8477\r\nContent-Length: 1024\r\n\r\n", Body: "length", BodyLen: 1024},
					{Head: "POST /c HTTP/1.1\nTransfer-Encoding: chunked\n\n", Body: "chunked", BodyLen: 1024, Chunks: []int{1000, 24}},
				},
				Close: HTTPClose{How: "fin", Idle: 5400},
			},
			want: []string{
				"alpn:http/1.1",
				"c:h1 GET /a HTTP/1.1",
				"c:h1h Host: *",
				"c:h1h User-Agent: *",
				"c:h1h Accept: */*",
				"c:h1 POST /b HTTP/1.1",
				"c:h1h Host: *",
				"c:h1h Content-Length: 1024",
				"c:h1body length=1024",
				"c:h1 POST /c HTTP/1.1 (lf)",
				"c:h1h Transfer-Encoding: chunked (lf)",
				"c:h1body chunked=1000,24",
				"close:fin idle=5s",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeHTTP(tt.give)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got:\n%s\nwant:\n%s", lines(got), lines(tt.want))
			}
		})
	}
}

func lines(s []string) string {
	var out string
	for _, l := range s {
		out += "\t" + l + "\n"
	}
	return out
}

func TestHTTPConnJSONRoundTrip(t *testing.T) {
	give := HTTPConn{
		Port: 8470, SNI: "probe.lab", Offered: []string{"h2"}, ALPN: "h2", Remote: "10.0.0.2:41000",
		Accepted: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		Frames: []ClientFrame{{At: 1.5, ServerBytes: 15, H2Frame: H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x25,
			Priority: &H2Priority{Weight: 255, Exclusive: true}, Fields: []HPACKField{{Rep: RepSizeUpdate}, {Rep: RepIndexed, Index: 2, Name: ":method", Value: "GET"}}}}},
		Server:   []ServerFrame{{At: 0.2, End: 15, H2Frame: H2Frame{Type: "SETTINGS", Len: 6, Settings: []H2Setting{{ID: 3, Value: 100}}}}},
		Requests: []H1Request{{Head: "GET / HTTP/1.1\r\n\r\n", Body: "chunked", BodyLen: 3, Chunks: []int{3}}},
		Close:    HTTPClose{How: "error", Err: "bad preface", At: 3, Idle: 1},
	}
	b, err := json.Marshal(give)
	if err != nil {
		t.Fatal(err)
	}
	var got HTTPConn
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, give) {
		t.Errorf("round trip:\n got %+v\nwant %+v", got, give)
	}
}

// TestNormalizeLongBody checks that a long request body is one step, wherever its frames split.
func TestNormalizeLongBody(t *testing.T) {
	steps := func(sizes ...int) []string {
		c := HTTPConn{Frames: []ClientFrame{{H2Frame: H2Frame{Type: "HEADERS", Stream: 1, Flags: 0x4}}}}
		for i, n := range sizes {
			f := H2Frame{Type: "DATA", Stream: 1, Len: n}
			if i == len(sizes)-1 {
				f.Flags = 0x1
			}
			c.Frames = append(c.Frames, ClientFrame{H2Frame: f})
		}
		return NormalizeHTTP(c)
	}
	a, b := steps(16384, 16384, 16384, 16384, 4464), steps(16384, 16383, 16385, 16384, 4464)
	if !slices.Equal(a, b) || !slices.Contains(a, "c:data s1 len=70000 end_stream") {
		t.Errorf("steps %q and %q, want one DATA step of 70000 octets in both", a, b)
	}
}
