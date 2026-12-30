package wiredin

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNamedHTTPStacksValid(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range _namedHTTPStacks {
		t.Run(n.name, func(t *testing.T) {
			if err := n.stack().Validate(); err != nil {
				t.Errorf("Validate() = %v", err)
			}
			if seen[n.name] {
				t.Errorf("name %q appears twice", n.name)
			}
			seen[n.name] = true
		})
	}
}

func TestProfileJSONHTTPByName(t *testing.T) {
	for _, n := range _namedHTTPStacks {
		t.Run(n.name, func(t *testing.T) {
			give := Profile{Name: "x", Spec: everyExtensionSpec, HTTP: n.stack()}
			b, err := MarshalProfileJSON(give)
			if err != nil {
				t.Fatal(err)
			}
			if want := `"http":"` + n.name + `"`; !strings.Contains(string(b), want) {
				t.Errorf("JSON lacks %s:\n%s", want, b)
			}
			got, err := UnmarshalProfileJSON(b)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.HTTP, give.HTTP) {
				t.Errorf("HTTP = %+v, want %+v", got.HTTP, give.HTTP)
			}
		})
	}
}

func TestProfileJSONHTTPAsObject(t *testing.T) {
	tests := []struct {
		name string
		give HTTPStack
	}{
		{name: "full", give: fullHTTPStack()},
		{name: "h1 only", give: HTTPStack{Conn: ConnPolicy{TCPKeepAlive: 15 * time.Second}}},
		{name: "minimal h2", give: HTTPStack{H2: minimalH2()}},
	}
	for _, n := range _namedHTTPStacks {
		tests = append(tests, struct {
			name string
			give HTTPStack
		}{name: n.name, give: n.stack()})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj, err := marshalHTTPObject(tt.give)
			if err != nil {
				t.Fatal(err)
			}
			b := profileWithHTTP(t, 3, string(obj))
			got, err := UnmarshalProfileJSON([]byte(b))
			if err != nil {
				t.Fatalf("%v\n%s", err, obj)
			}
			if !reflect.DeepEqual(got.HTTP, tt.give) {
				t.Errorf("HTTP = %+v, want %+v\njson %s", got.HTTP, tt.give, obj)
			}
		})
	}
}

func TestProfileJSONHTTPExample(t *testing.T) {
	give := `{
		"h1": {"headers": [{"name": "Host", "kind": "computed", "pin": true}, {"kind": "caller"},
			{"name": "Accept-Encoding", "value": "gzip, br", "kind": "default",
				"on_caller": "append"},
			{"name": "Content-Length", "kind": "computed", "pin": true}]},
		"h2": {"settings": [{"id": "ENABLE_PUSH", "value": 0},
				{"id": "INITIAL_WINDOW_SIZE", "value": 65535}, {"id": "0x000a", "value": 7}],
			"conn_window_increment": 67043329,
			"pseudo_order": [":method", ":scheme", ":authority", ":path"],
			"hpack": {"huffman": "never", "index_static": [[2, 4], [6, 7]], "insert": "none"},
			"start": "after_settings", "writes": {"headers_with_body": true, "data": "buffered"},
			"end_stream_alone": true, "flow": {"update_divisor": 8, "growth": {"max": 16777216}},
			"ping": {"burst": 4, "interval_ms": 2000, "payload": "count_down",
				"carry_window_update": true},
			"goaway": {"drain": "close", "on_error": "goaway", "on_close": "goaway_always",
				"close_debug": "bye", "rules": [
				{"cause": "push", "code": "INTERNAL_ERROR"},
				{"cause": "frame_size", "debug": "Framer error: 9 (INVALID_CONTROL_FRAME_SIZE)."},
				{"cause": "conn_window", "code": "0x00001234"},
				{"cause": "stream_window", "action": "fatal"},
				{"cause": "conn_data", "action": "ignore"}]},
			"refused": "no_alpn", "no_settings": "h1_only", "first_stream_id": 1,
			"idle": {"timeout_ms": 170000, "tcp_keep_alive_ms": 600000, "ping_ms": 58000,
				"ping_timeout_ms": 8000}},
		"conn": {"idle_timeout_ms": 60000, "idle_check": "request",
			"retry": {"max_attempts": 4, "h1_stale": {"mode": "no_body", "eof_only": true},
				"conn_error": {"mode": "safe"}, "conn_error_causes": ["push"],
				"refused_limit": 2}}
	}`
	want := HTTPStack{
		H1: H1Stack{Headers: HeaderTemplate{
			{Name: "Host", Kind: FieldComputed, Pin: true},
			{Kind: FieldCaller},
			{Name: "Accept-Encoding", Value: "gzip, br", Kind: FieldDefault, OnCaller: CallerAppend},
			{Name: "Content-Length", Kind: FieldComputed, Pin: true},
		}},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingEnablePush, Value: 0},
				{ID: SettingInitialWindowSize, Value: 65535},
				{ID: 0xa, Value: 7},
			},
			ConnWindowIncrement: 67043329,
			FirstStreamID:       1,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoScheme, PseudoAuthority, PseudoPath,
			},
			HPACK: HPACKPolicy{
				Huffman:     HuffmanNever,
				IndexStatic: StaticIndexes(2, 3, 4, 6, 7),
				Insert:      InsertNone,
			},
			Start:          StartAfterSettings,
			Writes:         H2Writes{HeadersWithBody: true, Data: DataBuffered},
			EndStreamAlone: true,
			Flow:           FlowPolicy{UpdateDivisor: 8, Growth: &WindowGrowth{Max: 16 << 20}},
			Ping: &RTTProbe{
				Burst:             4,
				Interval:          2 * time.Second,
				Payload:           PayloadCountDown,
				CarryWindowUpdate: true,
			},
			GoAway: GoAwayPolicy{
				Drain:   DrainClose,
				OnError: ErrorGoAway,
				OnClose: CloseGoAwayAlways, CloseDebug: "bye",
				Rules: []ErrorRule{
					{Cause: CausePush, Code: H2InternalError},
					{Cause: CauseFrameSize, Debug: "Framer error: 9 (INVALID_CONTROL_FRAME_SIZE)."},
					{Cause: CauseConnWindow, Code: 0x1234},
					{Cause: CauseStreamWindow, Action: RuleFatal},
					{Cause: CauseConnData, Action: RuleIgnore},
				},
			},
			Refused:    RefusalNoALPN,
			NoSettings: RefusalH1Only,
			Idle: &H2Idle{
				Timeout: 170 * time.Second, TCPKeepAlive: 10 * time.Minute, Ping: 58 * time.Second,
				PingTimeout: 8 * time.Second,
			},
		},
		Conn: ConnPolicy{
			IdleTimeout: time.Minute,
			IdleCheck:   IdleOnRequest,
			Retry: RetryPolicy{
				MaxAttempts:     4,
				H1Stale:         Resend{Mode: RetryNoBody, EOFOnly: true},
				ConnError:       Resend{Mode: RetrySafe},
				ConnErrorCauses: []ConnErrorCause{CausePush},
				RefusedLimit:    2,
			},
		},
	}
	got, err := UnmarshalProfileJSON([]byte(profileWithHTTP(t, 3, give)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.HTTP, want) {
		t.Errorf("HTTP = %+v, want %+v", got.HTTP, want)
	}
}

func TestProfileJSONHTTPOmittedWhenZero(t *testing.T) {
	b, err := MarshalProfileJSON(Profile{Name: "x", Spec: everyExtensionSpec})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"http"`) || !strings.Contains(string(b), `"version":3`) {
		t.Errorf("zero HTTPStack: %s", b)
	}
}

func TestProfileJSONOldVersionsHaveZeroHTTP(t *testing.T) {
	spec, err := MarshalSpecJSON(everyExtensionSpec())
	if err != nil {
		t.Fatal(err)
	}
	nss, err := json.Marshal(NSS())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		give string
	}{
		{
			name: "v1",
			give: fmt.Sprintf(`{"version":1,"name":"x","spec":%s,"stack":%s}`, spec, nss),
		},
		{name: "v2", give: fmt.Sprintf(`{"version":2,"name":"x","spec":%s,"stack":"nss"}`, spec)},
		{name: "v3", give: fmt.Sprintf(`{"version":3,"name":"x","spec":%s,"stack":"nss"}`, spec)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := UnmarshalProfileJSON([]byte(tt.give))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.HTTP, HTTPStack{}) {
				t.Errorf("HTTP = %+v, want the zero HTTPStack", got.HTTP)
			}
		})
	}
}

func TestProfileJSONHTTPRejects(t *testing.T) {
	const h2 = `"pseudo_order": [":method", ":scheme", ":authority", ":path"],
		"hpack": {"huffman": "never", "insert": "none"}`
	tests := []struct {
		name    string
		version int
		give    string
		want    string
	}{
		{name: "http in v2", version: 2, give: `"dotnet"`, want: "version 2 has no http"},
		{name: "unknown name", version: 3, give: `"wget"`, want: `unknown http stack "wget"`},
		{name: "unknown field", version: 3, give: `{"h1": {"bogus": 1}}`, want: "bogus"},
		{name: "unknown h2 field", version: 3, give: `{"h2": {` + h2 + `, "x": 1}}`, want: `"x"`},
		{
			name:    "bad field kind",
			version: 3,
			give:    `{"h1": {"headers": [{"kind": "Caller"}]}}`,
			want:    `unknown field kind "Caller"`,
		},
		{
			name:    "missing field kind",
			version: 3,
			give:    `{"h1": {"headers": [{"name": "Host"}]}}`,
			want:    "unknown kind 0",
		},
		{
			name:    "bad header case",
			version: 3,
			give:    `{"h1": {"case": "Title"}}`,
			want:    `unknown header case "Title"`,
		},
		{
			name:    "pinned caller slot",
			version: 3,
			give:    `{"h1": {"headers": [{"kind": "caller", "pin": true}]}}`,
			want:    `caller field "" is pinned`,
		},
		{
			name:    "bad version",
			version: 3,
			give:    `{"h1": {"version": "2"}}`,
			want:    `HTTP/1 version "2"`,
		},
		{
			name:    "retry as a bare mode",
			version: 3,
			give:    `{"conn": {"retry": "unanswered"}}`,
			want:    "cannot unmarshal string",
		},
		{
			name:    "bad setting",
			version: 3,
			give:    `{"h2": {"settings": [{"id": "PUSH", "value": 0}], ` + h2 + `}}`,
			want:    `unknown setting "PUSH"`,
		},
		{
			name:    "bad pseudo",
			version: 3,
			give: `{"h2": {"pseudo_order": [":method", ":scheme", ":host", ":path"],
				"hpack": {}}}`,
			want: `pseudo-header ":host"`,
		},
		{
			name:    "short pseudo order",
			version: 3,
			give:    `{"h2": {"pseudo_order": [":method", ":scheme", ":path"], "hpack": {}}}`,
			want:    "3 entries, want 4",
		},
		{
			name:    "bad huffman",
			version: 3,
			give: `{"h2": {"pseudo_order": [":method", ":scheme", ":authority", ":path"],
				"hpack": {"huffman": "sometimes", "insert": "none"}}}`,
			want: `huffman mode "sometimes"`,
		},
		{
			name:    "bad index_static",
			version: 3,
			give: `{"h2": {"pseudo_order": [":method", ":scheme", ":authority", ":path"],
				"hpack": {"huffman": "never", "insert": "none", "index_static": [[1, 300]]}}}`,
			want: "index_static run [1 300] is not [first, last] within 1..61",
		},
		{
			name:    "index_static run of one index",
			version: 3,
			give: `{"h2": {"pseudo_order": [":method", ":scheme", ":authority", ":path"],
				"hpack": {"huffman": "never", "insert": "none", "index_static": [[4]]}}}`,
			want: "index_static run [4] is not [first, last]",
		},
		{
			name:    "index_static reversed run",
			version: 3,
			give: `{"h2": {"pseudo_order": [":method", ":scheme", ":authority", ":path"],
				"hpack": {"huffman": "never", "insert": "none", "index_static": [[7, 2]]}}}`,
			want: "index_static run [7 2]",
		},
		{
			name:    "bad caller value",
			version: 3,
			give:    `{"h1": {"headers": [{"name": "A", "kind": "default", "on_caller": "merge"}]}}`,
			want:    `caller value "merge"`,
		},
		{
			name:    "bad resend mode",
			version: 3,
			give:    `{"conn": {"retry": {"h2_stale": {"mode": "always"}}}}`,
			want:    `retry mode "always"`,
		},
		{
			name:    "bad idle check",
			version: 3,
			give:    `{"conn": {"idle_check": "never"}}`,
			want:    `idle check "never"`,
		},
		{
			name:    "bad conn error cause",
			version: 3,
			give:    `{"conn": {"retry": {"conn_error_causes": ["ping"]}}}`,
			want:    `connection error cause "ping"`,
		},
		{
			name:    "bad data write",
			version: 3,
			give:    `{"h2": {` + h2 + `, "writes": {"data": "later"}}}`,
			want:    `data write "later"`,
		},
		{
			name:    "bad rule cause",
			version: 3,
			give: `{"h2": {` + h2 + `, "goaway": {"on_error": "goaway",
				"rules": [{"cause": "timeout"}]}}}`,
			want: `connection error cause "timeout"`,
		},
		{
			name:    "bad rule code",
			version: 3,
			give: `{"h2": {` + h2 + `, "goaway": {"on_error": "goaway",
				"rules": [{"cause": "push", "code": "0x12"}]}}}`,
			want: `error code "0x12"`,
		},
		{
			name:    "bad payload",
			version: 3,
			give:    `{"h2": {` + h2 + `, "ping": {"interval_ms": 1, "payload": "up"}}}`,
			want:    `ping payload "up"`,
		},
		{
			name:    "bad goaway",
			version: 3,
			give:    `{"h2": {` + h2 + `, "goaway": {"on_error": "reset"}}}`,
			want:    `error action "reset"`,
		},
		{
			name:    "duration as string",
			version: 3,
			give:    `{"conn": {"idle_timeout_ms": "60s"}}`,
			want:    "idle_timeout_ms",
		},
		{
			name:    "fractional duration",
			version: 3,
			give:    `{"conn": {"idle_timeout_ms": 1.5}}`,
			want:    "idle_timeout_ms",
		},
		{
			name:    "negative duration",
			version: 3,
			give:    `{"conn": {"tcp_keep_alive_ms": -1}}`,
			want:    "negative TCP keep-alive",
		},
		{
			name:    "negative h2 idle duration",
			version: 3,
			give:    `{"h2": {` + h2 + `, "idle": {"ping_ms": -1}}}`,
			want:    "negative idle ping",
		},
		{
			name:    "bad body write",
			version: 3,
			give:    `{"h1": {"body_write": "records"}}`,
			want:    `body write "records"`,
		},
		{
			name:    "overflowing duration",
			version: 3,
			give:    `{"conn": {"idle_timeout_ms": 9223372036854775807}}`,
			want:    "overflows a duration",
		},
		{
			name:    "zero ping interval",
			version: 3,
			give:    `{"h2": {` + h2 + `, "ping": {"interval_ms": 0, "payload": "zero"}}}`,
			want:    "ping interval 0s is not positive",
		},
		{
			name:    "growth without ping",
			version: 3,
			give:    `{"h2": {` + h2 + `, "flow": {"growth": {"max": 65536}}}}`,
			want:    "window growth needs Ping",
		},
		{
			name:    "even first stream",
			version: 3,
			give:    `{"h2": {` + h2 + `, "first_stream_id": 2}}`,
			want:    "first stream id 2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := UnmarshalProfileJSON([]byte(profileWithHTTP(t, tt.version, tt.give)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestProfileJSONHTTPExplicitZeroNames(t *testing.T) {
	give := `{
		"h1": {"version": "1.1", "case": "as_given", "body_write": "with_head", "connect": [],
			"headers": []},
		"h2": {"pseudo_order": [":method", ":scheme", ":authority", ":path"],
			"hpack": {"huffman": "never", "insert": "none"}, "start": "immediately",
			"goaway": {"drain": "until_idle", "on_error": "close", "on_close": "quiet",
				"rules": []},
			"refused": "keep_offering"},
		"conn": {"retry": {"h1_stale": {"mode": "none"}, "conn_error": {"mode": "none", "max": 0}},
			"idle_timeout_ms": 0}
	}`
	got, err := UnmarshalProfileJSON([]byte(profileWithHTTP(t, 3, give)))
	if err != nil {
		t.Fatal(err)
	}
	if want := (HTTPStack{H2: minimalH2()}); !reflect.DeepEqual(got.HTTP, want) {
		t.Errorf("HTTP = %+v, want %+v", got.HTTP, want)
	}
}

func TestMarshalProfileJSONHTTPRejects(t *testing.T) {
	tests := []struct {
		name string
		give HTTPStack
		want string
	}{
		{
			name: "sub-millisecond idle timeout",
			give: HTTPStack{Conn: ConnPolicy{IdleTimeout: 1500 * time.Microsecond}},
			want: "not a whole number of milliseconds",
		},
		{
			name: "sub-millisecond ping interval",
			give: HTTPStack{H2: &H2Stack{
				PseudoOrder: minimalH2().PseudoOrder,
				HPACK:       minimalH2().HPACK,
				Ping:        &RTTProbe{Interval: time.Nanosecond, Payload: PayloadZero},
			}},
			want: "not a whole number of milliseconds",
		},
		{
			name: "invalid stack",
			give: HTTPStack{Conn: ConnPolicy{Retry: RetryPolicy{H2Stale: Resend{Mode: 7}}}},
			want: "unknown mode 7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Profile{Name: "x", Spec: everyExtensionSpec, HTTP: tt.give}
			_, err := MarshalProfileJSON(p)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestPresetHTTPStacks(t *testing.T) {
	tests := []struct {
		give string
		want HTTPStack
	}{
		{give: "dotnet-10", want: dotNetHTTP()},
		{give: "dotnet-6", want: dotNet6HTTP()},
		{give: "okhttp-jvm-25", want: okHTTP4()},
		{give: "python-urllib-3.14", want: urllibHTTP()},
		{give: "openssl-3.5", want: http10()},
		{give: "curl-8.23", want: curlHTTP()},
		{give: "chrome-158", want: chromeHTTP()},
		{give: "firefox-161", want: firefoxHTTP()},
		{give: "edge-158", want: edgeHTTP()},
		{give: "safari-26", want: safariHTTP()},
		{give: "android-16", want: okHTTP5()},
	}
	for _, tt := range tests {
		t.Run(tt.give, func(t *testing.T) {
			p, err := Preset(tt.give)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(p.HTTP, tt.want) {
				t.Errorf("HTTP = %+v, want %+v", p.HTTP, tt.want)
			}
			scribble(reflect.ValueOf(&p.HTTP))
			again, err := Preset(tt.give)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(again.HTTP, tt.want) {
				t.Error("changing one preset's HTTP changed the next")
			}
		})
	}
}

func TestPresetFilesNameHTTPStacks(t *testing.T) {
	want := map[string]string{
		"dotnet-10":          "dotnet",
		"dotnet-6":           "dotnet6",
		"okhttp-jvm-25":      "okhttp4",
		"python-urllib-3.14": "urllib",
		"nzbget-26.3":        "nzbget",
		"nzbhydra2-9.4":      "nzbhydra2",
		"prowlarr-3.1":       "prowlarr",
		"sabnzbd-5.2":        "sabnzbd",
		"sabnzbd-search-5.2": "sabnzbd-search",
		"openssl-3.5":        "http10",
		"curl-8.23":          "curl",
		"android-16":         "okhttp5",
	}
	// Preset updates add files for these, which keep the browser's stack.
	browsers := map[string]string{
		"chrome":  "chrome",
		"edge":    "edge",
		"firefox": "firefox",
		"safari":  "safari",
	}
	got := map[string]string{}
	for browser, files := range presetFiles() {
		for _, f := range files {
			name := browser + "-" + f.versions[0]
			if stack, ok := browsers[browser]; ok {
				if f.httpRef != stack {
					t.Errorf("%s names HTTP stack %q, want %q", name, f.httpRef, stack)
				}
				continue
			}
			if f.httpRef != "" {
				got[name] = f.httpRef
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("presets naming an HTTP stack = %v, want %v", got, want)
	}
}

// profileWithHTTP is a profile document of the given version whose "http" is http.
func profileWithHTTP(t *testing.T, version int, http string) string {
	t.Helper()
	spec, err := MarshalSpecJSON(everyExtensionSpec())
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"version":%d,"name":"x","spec":%s,"stack":"nss","http":%s}`,
		version, spec, http)
}
