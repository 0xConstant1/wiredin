package wiredin

import (
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fullHTTPStack is a valid stack with every slice and pointer set.
func fullHTTPStack() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "User-Agent", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "Accept-Encoding", Value: "identity", Kind: FieldDefault, Pin: true},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true, OnCaller: CallerOverride},
				{
					Name: "Connection", Value: "close", Kind: FieldDefault, OnCaller: CallerOverride,
					Hashed: true,
				},
				{Name: "Sec-Fetch-Site", Value: "none", Kind: FieldDefault, Secure: true},
				{Name: "Accept", Value: "a", Plain: "b", Kind: FieldDefault},
			},
			BodyHeaders: HeaderTemplate{
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Kind: FieldCaller},
			},
			Case:         CaseTitle,
			BodyWrite:    BodyApart,
			MergeMax:     1400,
			FailNoNotify: true,
			LastNotifies: true,
			Connect: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed},
				{Kind: FieldCaller},
			},
		},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingHeaderTableSize, Value: 65536},
				{ID: SettingEnablePush, Value: 0},
				{ID: SettingInitialWindowSize, Value: 6291456},
				{ID: SettingMaxFrameSize, Value: 1 << 14},
				{ID: SettingMaxHeaderListSize, Value: 262144},
				{ID: 0xa, Value: 7},
			},
			ConnWindowIncrement:   15663105,
			StreamWindowIncrement: 1 << 20,
			PriorityFrames: []H2PriorityFrame{
				{StreamID: 3, Priority: H2Priority{Weight: 200}},
				{StreamID: 5, Priority: H2Priority{StreamDep: 3, Exclusive: true}},
			},
			FirstStreamID: 3,
			PseudoOrder:   [4]PseudoHeader{PseudoMethod, PseudoAuthority, PseudoScheme, PseudoPath},
			Priority:      &H2Priority{Exclusive: true, Weight: 255},
			PriorityChain: true,
			Headers: HeaderTemplate{
				{Kind: FieldCaller},
				{Name: "priority", Value: "u=0, i", Kind: FieldDefault},
				{Name: "accept-encoding", Value: "gzip, br", Kind: FieldDefault, OnCaller: CallerAppend},
			},
			BodyHeaders: HeaderTemplate{
				{Name: "content-type", Kind: FieldCaller},
				{Kind: FieldCaller},
			},
			HPACK: HPACKPolicy{
				Huffman:     HuffmanShorter,
				IndexStatic: StaticIndexes(2, 3, 4, 6, 7, 16),
				Insert:      InsertRegular,
				Never:       []string{"cookie"},
				NoIndex:     []string{":path", "etag"},
				Literal:     NameLast,

				IgnoreMaxTableSize: true,

				AnnounceUnchanged: true,
				NeverShortCookies: true,
				MaxEntryPercent:   75,
			},
			Writes: H2Writes{
				RequestWithPreface: true, HeadersWithBody: true, Data: DataBuffered,
				ControlRecords: true, BodyFirst: true,
			},
			EndStreamAlone:     true,
			EmptyBodyInHeaders: true,
			SplitCookies:       true,
			H1Required:         H1FallbackReused,
			ResetRetires:       true,
			Flow: FlowPolicy{
				UpdateDivisor: 8, Growth: &WindowGrowth{Max: 16 << 20}, SmallAfter: 5 * time.Second,
				StreamUpdate: 500_000,
			},
			Ping: &RTTProbe{
				Burst:             4,
				Interval:          2 * time.Second,
				Payload:           PayloadCountDown,
				CarryWindowUpdate: true,
			},
			GoAway: GoAwayPolicy{
				Drain:   DrainClose,
				OnError: ErrorGoAwayAndResets,
				OnClose: CloseGoAway, CloseDebug: "bye\x00", ErrorNoNotify: true,
				ErrorLinger: time.Second, OnHangup: true, TooLargeResets: true,
				Rules: []ErrorRule{
					{Cause: CauseFrameSize, Debug: "Framer error: 9 (INVALID_CONTROL_FRAME_SIZE)."},
					{Cause: CausePush, Code: H2InternalError},
					{Cause: CauseConnWindow, Code: 0x1234},
					{Cause: CausePreface, Action: RuleIgnore},
					{Cause: CauseStreamWindow, Action: RuleCancel},
				},
			},
			Refused:    RefusalNoALPN,
			NoSettings: RefusalH1Only,
			Idle: &H2Idle{
				Timeout: 170 * time.Second, TCPKeepAlive: 10 * time.Minute, Ping: 58 * time.Second,
				PingTimeout: 8 * time.Second, RequestPing: 10 * time.Second,
				H1Required: &H1RequiredPing{
					Unused: 2 * time.Second, Used: 45 * time.Second, MaxUnanswered: 6,
				},
			},
		},
		Expect: &ExpectPolicy{
			Timeout: time.Second, Above: 1 << 20, BodyOnSuccess: true, Retry417: true,
		},
		Spelling: SpellingDotNet6,
		WebSocket: &WebSocketStack{
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Kind: FieldCaller},
				{Name: "Origin", Kind: FieldComputed, Pin: true},
				{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
			},
			Redirects:            20,
			RedirectHeaders:      HeaderTemplate{{Kind: FieldCaller}},
			PlainRedirectHeaders: HeaderTemplate{{Kind: FieldCaller}},
			H2: &WebSocketH2{
				Headers:   HeaderTemplate{{Name: "origin", Kind: FieldComputed}, {Kind: FieldCaller}},
				Priority:  &H2Priority{Exclusive: true, Weight: 146},
				DataMax:   16375,
				EndStream: true,
				Remembers: true,

				FaultEndsConn: true,
			},
			NoALPN:            true,
			NoCertCompression: true,
			Queue:             QueueHost,
			QueueDelay:        10 * time.Millisecond,
			FragmentRing:      131000,
			FragmentAbove:     1 << 16,
			HeaderApart:       1000,
			WriteMax:          8192,
			DeflateMin:        1024,
			PongEvery:         30 * time.Second,
			AppCloses:         true,
			CloseTimeout:      time.Minute,
			HangupTimeout:     time.Second,
			OnFault:           FaultReason,
			UTF8AtOnce:        true,
			BadCloseCodes:     []int{0, 1005},
			CloseCodes:        []int{1000},
			SilentFaults:      []WebSocketFault{FaultLength},
			Ignores:           []WebSocketFault{FaultMasked, FaultUTF8},
		},
		Conn: ConnPolicy{
			IdleTimeout:    time.Minute,
			IdleCheck:      IdleOnRequest,
			IdleCheckEvery: time.Second,
			MaxAge:         24 * time.Hour,
			CloseResets:    true,
			Hangup:         HangupAtOnce,
			ForgetAfter:    30 * time.Second,
			TCPKeepAlive:   10 * time.Second,
			ProbeInterval:  time.Second,
			TCPUserTimeout: 30 * time.Second,
			LongKeepAlive:  &LongKeepAlive{After: 66 * time.Second, Idle: 10 * time.Minute},
			Retry: RetryPolicy{
				H1Stale:         Resend{Mode: RetryNoBody, Max: 3, EOFOnly: true},
				H2Stale:         Resend{Mode: RetryUnanswered},
				H1New:           Resend{Mode: RetrySafe},
				H2New:           Resend{Mode: RetryUnanswered, Max: 2},
				H2Reset:         Resend{Mode: RetryNoBody, Max: 4, ReusedOnly: true},
				ConnError:       Resend{Mode: RetrySafe, Max: 9},
				ConnErrorCauses: []ConnErrorCause{CausePush, CauseFrameSize},
				RefusedMax:      2,
				RefusedLimit:    1,

				RefusedReusedOnly: true,
			},
		},
	}
}

func minimalH2() *H2Stack {
	return &H2Stack{
		PseudoOrder: [4]PseudoHeader{PseudoMethod, PseudoScheme, PseudoAuthority, PseudoPath},
		HPACK:       HPACKPolicy{Huffman: HuffmanNever, Insert: InsertNone},
	}
}

func TestHTTPStackValidateAccepts(t *testing.T) {
	tests := []struct {
		name string
		give HTTPStack
	}{
		{name: "zero", give: HTTPStack{}},
		{name: "full", give: fullHTTPStack()},
		{name: "minimal h2", give: HTTPStack{H2: minimalH2()}},
		{
			name: "http/1.0 with caller slot only",
			give: HTTPStack{H1: H1Stack{
				Version: H1Version10,
				Headers: HeaderTemplate{{Kind: FieldCaller}},
			}},
		},
		{
			name: "static set of all 61",
			give: HTTPStack{H2: &H2Stack{
				PseudoOrder: [4]PseudoHeader{PseudoMethod, PseudoScheme, PseudoAuthority, PseudoPath},
				HPACK: HPACKPolicy{
					Huffman: HuffmanNever, Insert: InsertNone, IndexStatic: StaticSpan(1, 61),
				},
			}},
		},
		{
			name: "h2 without an idle limit",
			give: HTTPStack{
				H2: &H2Stack{
					PseudoOrder: minimalH2().PseudoOrder,
					HPACK:       minimalH2().HPACK,
					Idle:        &H2Idle{NoTimeout: true},
				},
				Conn: ConnPolicy{IdleTimeout: time.Minute, IdleCheck: IdleOnRequest},
			},
		},
		{
			name: "named caller fields and default with empty value",
			give: HTTPStack{H1: H1Stack{Headers: HeaderTemplate{
				{Name: "Accept", Kind: FieldCaller},
				{Name: "X-Empty", Kind: FieldDefault},
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.give.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestHTTPStackValidateRejects(t *testing.T) {
	tests := []struct {
		name string
		give func(*HTTPStack)
		want string
	}{
		{
			name: "growth without ping",
			give: func(s *HTTPStack) { s.H2.Ping = nil },
			want: "h2: window growth needs Ping",
		},
		{
			name: "http/1.0 with computed transfer-encoding",
			give: func(s *HTTPStack) {
				s.H1.Version = H1Version10
				s.H1.Headers = HeaderTemplate{
					{Name: "Transfer-Encoding", Kind: FieldComputed},
					{Kind: FieldCaller},
				}
			},
			want: "h1: headers: HTTP/1.0 has no Transfer-Encoding",
		},
		{
			name: "request with preface after settings",
			give: func(s *HTTPStack) {
				s.H2.Writes.RequestWithPreface = true
				s.H2.Start = StartAfterSettings
			},
			want: "h2: a request cannot share the preface's write and wait for SETTINGS",
		},
		{
			name: "request with preface after a grace",
			give: func(s *HTTPStack) { s.H2.Start = StartSoon },
			want: "h2: a request cannot share the preface's write and wait for SETTINGS",
		},
		{
			name: "body first without headers with body",
			give: func(s *HTTPStack) { s.H2.Writes.HeadersWithBody = false },
			want: "h2: ",
		},
		{
			name: "unknown h1 fallback",
			give: func(s *HTTPStack) { s.H2.H1Required = H1FallbackOrigin + 100 },
			want: "h2: ",
		},
		{
			name: "no ping interval after HTTP_1_1_REQUIRED",
			give: func(s *HTTPStack) { s.H2.Idle.H1Required.Used = 0 },
			want: "h2: ",
		},
		{
			name: "entry percent above 100",
			give: func(s *HTTPStack) { s.H2.HPACK.MaxEntryPercent = 101 },
			want: "h2: ",
		},
		{
			name: "negative request ping",
			give: func(s *HTTPStack) { s.H2.Idle.RequestPing = -1 },
			want: "h2: ",
		},
		{
			name: "negative expect timeout",
			give: func(s *HTTPStack) { s.Expect.Timeout = -1 },
			want: "expect: ",
		},
		{
			name: "negative expect threshold",
			give: func(s *HTTPStack) { s.Expect.Above = -1 },
			want: "expect: ",
		},
		{
			name: "negative idle check interval",
			give: func(s *HTTPStack) { s.Conn.IdleCheckEvery = -1 },
			want: "conn: ",
		},
		{
			name: "negative max age",
			give: func(s *HTTPStack) { s.Conn.MaxAge = -1 },
			want: "conn: ",
		},
		{
			name: "merged body limit without BodyApart",
			give: func(s *HTTPStack) { s.H1.BodyWrite = BodyWithHead },
			want: "h1: a merged body limit without BodyApart",
		},
		{
			name: "negative merged body limit",
			give: func(s *HTTPStack) { s.H1.MergeMax = -1 },
			want: "h1: negative merged body limit -1",
		},
		{
			name: "unknown hangup mode",
			give: func(s *HTTPStack) { s.Conn.Hangup = HangupUnseen + 1 },
			want: "conn: unknown hangup mode 4",
		},
		{
			name: "hangup reset without its checks",
			give: func(s *HTTPStack) { s.Conn.Hangup = HangupReset },
			want: "conn: HangupReset without IdleOnSocketRequest",
		},
		{
			name: "negative small window update delay",
			give: func(s *HTTPStack) { s.H2.Flow.SmallAfter = -1 },
			want: "h2: negative small window update delay -1ns",
		},
		{
			name: "negative refusal memory",
			give: func(s *HTTPStack) { s.Conn.ForgetAfter = -1 },
			want: "conn: negative refusal memory -1ns",
		},
		{
			name: "negative websocket limit",
			give: func(s *HTTPStack) { s.WebSocket.WriteMax = -1 },
			want: "websocket: negative write limit -1",
		},
		{
			name: "websocket fragments of no ring",
			give: func(s *HTTPStack) { s.WebSocket.FragmentRing = 0 },
			want: "websocket: fragments above 65536 octets of a ring of 0",
		},
		{
			name: "websocket shrink check with a ring",
			give: func(s *HTTPStack) { s.WebSocket.DeflateSmaller = true },
			want: "websocket: DeflateSmaller or DeflateShrinks with a fragment ring",
		},
		{
			name: "negative websocket duration",
			give: func(s *HTTPStack) { s.WebSocket.PongEvery = -1 },
			want: "websocket: a negative duration",
		},
		{
			name: "websocket close code above 16 bits",
			give: func(s *HTTPStack) { s.WebSocket.BadCloseCodes[0] = 1 << 16 },
			want: "websocket: close code 65536 does not fit in a Close",
		},
		{
			name: "unknown silent websocket fault",
			give: func(s *HTTPStack) { s.WebSocket.SilentFaults = []WebSocketFault{0} },
			want: "websocket: unknown fault 0",
		},
		{
			name: "websocket stream both ended and reset",
			give: func(s *HTTPStack) { s.WebSocket.H2.Resets = true },
			want: "websocket: h2: a Close both ends the stream and leaves it to a reset",
		},
		{
			name: "unknown websocket queue",
			give: func(s *HTTPStack) { s.WebSocket.Queue = QueueHost + 1 },
			want: "websocket: unknown queue 3",
		},
		{
			name: "websocket queue delay without a queue",
			give: func(s *HTTPStack) { s.WebSocket.Queue = QueueNone },
			want: "websocket: a queue delay without a queue",
		},
		{
			name: "unknown websocket fault report",
			give: func(s *HTTPStack) { s.WebSocket.OnFault = FaultProtocol + 1 },
			want: "websocket: unknown fault report 4",
		},
		{
			name: "unknown websocket fault",
			give: func(s *HTTPStack) { s.WebSocket.Ignores[0] = FaultDeflate + 1 },
			want: "websocket: unknown fault 11",
		},
		{
			name: "websocket fault no client gets past",
			give: func(s *HTTPStack) { s.WebSocket.Ignores[0] = FaultOpcode },
			want: "websocket: fault 3 cannot be ignored",
		},
		{
			name: "uppercase websocket h2 header",
			give: func(s *HTTPStack) { s.WebSocket.H2.Headers[0].Name = "Origin" },
			want: "websocket: h2 headers: ",
		},
		{
			name: "negative websocket DATA limit",
			give: func(s *HTTPStack) { s.WebSocket.H2.DataMax = -1 },
			want: "websocket: h2: negative DATA limit -1",
		},
		{
			name: "long keep-alive without a start",
			give: func(s *HTTPStack) { s.Conn.LongKeepAlive.After = 0 },
			want: "conn: ",
		},
		{
			name: "reused only outside h2 reset",
			give: func(s *HTTPStack) { s.Conn.Retry.H1New.ReusedOnly = true },
			want: "conn: retry h1 new: reused only applies to h2 reset",
		},
		{
			name: "even first stream id",
			give: func(s *HTTPStack) { s.H2.FirstStreamID = 2 },
			want: "h2: first stream id 2 is not odd and below 2^31",
		},
		{
			name: "first stream id past 2^31-1",
			give: func(s *HTTPStack) { s.H2.FirstStreamID = 1<<32 - 1 },
			want: "h2: first stream id 4294967295",
		},
		{
			name: "duplicate setting",
			give: func(s *HTTPStack) {
				s.H2.Settings = append(s.H2.Settings, H2Setting{ID: SettingEnablePush})
			},
			want: "h2: setting 0x2 appears twice",
		},
		{
			name: "enable push 2",
			give: func(s *HTTPStack) { s.H2.Settings[1].Value = 2 },
			want: "h2: setting 0x2 is 2, not 0 or 1",
		},
		{
			name: "no rfc7540 priorities 2",
			give: func(s *HTTPStack) {
				s.H2.Settings[5] = H2Setting{ID: SettingNoRFC7540Priorities, Value: 2}
			},
			want: "h2: setting 0x9 is 2",
		},
		{
			name: "initial window past 2^31-1",
			give: func(s *HTTPStack) { s.H2.Settings[2].Value = 1 << 31 },
			want: "h2: initial window size 2147483648",
		},
		{
			name: "max frame size too small",
			give: func(s *HTTPStack) { s.H2.Settings[3].Value = 1<<14 - 1 },
			want: "h2: max frame size 16383",
		},
		{
			name: "max frame size too large",
			give: func(s *HTTPStack) { s.H2.Settings[3].Value = 1 << 24 },
			want: "h2: max frame size 16777216",
		},
		{
			name: "conn window overflows",
			give: func(s *HTTPStack) { s.H2.ConnWindowIncrement = 1<<31 - 65535 },
			want: "h2: conn window increment 2147418113",
		},
		{
			name: "stream window overflows its own initial window",
			give: func(s *HTTPStack) { s.H2.StreamWindowIncrement = 1<<31 - 6291456 },
			want: "h2: stream window increment 2141192192",
		},
		{
			name: "huffman past the last mode",
			give: func(s *HTTPStack) { s.H2.HPACK.Huffman = HuffmanAlways + 1 },
			want: "h2: hpack: unknown huffman mode 4",
		},
		{
			name: "zero pseudo order",
			give: func(s *HTTPStack) { s.H2.PseudoOrder = [4]PseudoHeader{} },
			want: "h2: pseudo order [0 0 0 0] is not a permutation",
		},
		{
			name: "repeated pseudo header",
			give: func(s *HTTPStack) { s.H2.PseudoOrder[3] = PseudoMethod },
			want: "h2: pseudo order [1 2 3 1] is not a permutation",
		},
		{
			name: "static index 0",
			give: func(s *HTTPStack) { s.H2.HPACK.IndexStatic = StaticIndexes(0, 2) },
			want: "h2: hpack: static set 0x5 holds an index outside 1..61",
		},
		{
			name: "static span past 61",
			give: func(s *HTTPStack) { s.H2.HPACK.IndexStatic = StaticSpan(2, 62) },
			want: "h2: hpack: static set",
		},
		{
			name: "static bit 62",
			give: func(s *HTTPStack) { s.H2.HPACK.IndexStatic = 1 << 62 },
			want: "h2: hpack: static set 0x4000000000000000 holds an index outside 1..61",
		},
		{
			name: "unknown literal name",
			give: func(s *HTTPStack) { s.H2.HPACK.Literal = NameLast + 1 },
			want: "h2: hpack: unknown literal name 3",
		},
		{
			name: "zero huffman",
			give: func(s *HTTPStack) { s.H2.HPACK.Huffman = 0 },
			want: "h2: hpack: unknown huffman mode 0",
		},
		{
			name: "zero insert",
			give: func(s *HTTPStack) { s.H2.HPACK.Insert = 0 },
			want: "h2: hpack: unknown insert mode 0",
		},
		{
			name: "uppercase never-indexed name",
			give: func(s *HTTPStack) { s.H2.HPACK.Never = []string{"Cookie"} },
			want: `h2: hpack: never-indexed name "Cookie"`,
		},
		{
			name: "two caller slots in h1 headers",
			give: func(s *HTTPStack) {
				s.H1.Headers = append(s.H1.Headers, TemplateField{Kind: FieldCaller})
			},
			want: "h1: headers: more than one caller slot",
		},
		{
			name: "two caller slots in connect",
			give: func(s *HTTPStack) {
				s.H1.Connect = append(s.H1.Connect, TemplateField{Kind: FieldCaller})
			},
			want: "h1: connect: more than one caller slot",
		},
		{
			name: "two caller slots in h2 headers",
			give: func(s *HTTPStack) {
				s.H2.Headers = append(s.H2.Headers, TemplateField{Kind: FieldCaller})
			},
			want: "h2: headers: more than one caller slot",
		},
		{
			name: "zero field kind",
			give: func(s *HTTPStack) { s.H1.Headers[0].Kind = 0 },
			want: `h1: headers: field "Host" has unknown kind 0`,
		},
		{
			name: "unnamed default field",
			give: func(s *HTTPStack) {
				s.H1.Headers[2] = TemplateField{Value: "x", Kind: FieldDefault}
			},
			want: "h1: headers: a field of kind 3 has no name",
		},
		{
			name: "pinned caller field",
			give: func(s *HTTPStack) { s.H1.Headers[1].Pin = true },
			want: `h1: headers: caller field "User-Agent" is pinned`,
		},
		{
			name: "pinned caller slot",
			give: func(s *HTTPStack) { s.H2.Headers[0].Pin = true },
			want: `h2: headers: caller field "" is pinned`,
		},
		{
			name: "unknown header case",
			give: func(s *HTTPStack) { s.H1.Case = CaseTemplate + 1 },
			want: "h1: unknown header case 3",
		},
		{
			name: "value on a computed field",
			give: func(s *HTTPStack) { s.H1.Headers[0].Value = "example.com" },
			want: `h1: headers: field "Host" has a value but is not FieldDefault`,
		},
		{
			name: "field twice in another case",
			give: func(s *HTTPStack) {
				s.H1.Headers = append(s.H1.Headers, TemplateField{Name: "HOST", Kind: FieldCaller})
			},
			want: `h1: headers: field "HOST" appears twice`,
		},
		{
			name: "computed field the request cannot fill",
			give: func(s *HTTPStack) { s.H1.Headers[1].Kind = FieldComputed },
			want: `h1: headers: field "User-Agent" cannot be computed`,
		},
		{
			name: "field name with a space",
			give: func(s *HTTPStack) { s.H1.Headers[1].Name = "User Agent" },
			want: `h1: headers: field name "User Agent" is not a token`,
		},
		{
			name: "field value with CRLF",
			give: func(s *HTTPStack) { s.H1.Headers[3].Value = "identity\r\nX-Injected: 1" },
			want: `h1: headers: field "Accept-Encoding" has CR, LF or NUL`,
		},
		{
			name: "uppercase h2 field",
			give: func(s *HTTPStack) { s.H2.Headers[1].Name = "Priority" },
			want: `h2: headers: field "Priority" is not lowercase`,
		},
		{
			name: "connection-specific h2 field",
			give: func(s *HTTPStack) {
				s.H2.Headers[1] = TemplateField{Name: "transfer-encoding", Kind: FieldComputed}
			},
			want: `h2: headers: field "transfer-encoding" is connection-specific`,
		},
		{
			name: "pseudo-header in h2 template",
			give: func(s *HTTPStack) { s.H2.Headers[1].Name = ":path" },
			want: `h2: headers: field name ":path" is not a token`,
		},
		{
			name: "priority frame on stream 0",
			give: func(s *HTTPStack) { s.H2.PriorityFrames[0].StreamID = 0 },
			want: "h2: PRIORITY frame on stream 0",
		},
		{
			name: "priority frame on itself",
			give: func(s *HTTPStack) { s.H2.PriorityFrames[1].Priority.StreamDep = 5 },
			want: "h2: PRIORITY frame makes stream 5 depend on itself",
		},
		{
			name: "priority frame dependency past 2^31-1",
			give: func(s *HTTPStack) { s.H2.PriorityFrames[0].Priority.StreamDep = 1 << 31 },
			want: "h2: PRIORITY frame depends on stream 2147483648",
		},
		{
			name: "headers priority dependency past 2^31-1",
			give: func(s *HTTPStack) { s.H2.Priority.StreamDep = 1 << 31 },
			want: "h2: priority depends on stream 2147483648",
		},
		{
			name: "growth max 0",
			give: func(s *HTTPStack) { s.H2.Flow.Growth.Max = 0 },
			want: "h2: window growth max 0 is not in 1..2^31-1",
		},
		{
			name: "growth max past 2^31-1",
			give: func(s *HTTPStack) { s.H2.Flow.Growth.Max = 1 << 31 },
			want: "h2: window growth max 2147483648",
		},
		{
			name: "negative ping burst",
			give: func(s *HTTPStack) { s.H2.Ping.Burst = -1 },
			want: "h2: ping burst -1 is negative",
		},
		{
			name: "zero ping interval",
			give: func(s *HTTPStack) { s.H2.Ping.Interval = 0 },
			want: "h2: ping interval 0s is not positive",
		},
		{
			name: "zero ping payload",
			give: func(s *HTTPStack) { s.H2.Ping.Payload = 0 },
			want: "h2: unknown ping payload 0",
		},
		{
			name: "unknown start mode",
			give: func(s *HTTPStack) { s.H2.Start = StartSoon + 1 },
			want: "h2: unknown start mode 3",
		},
		{
			name: "unknown drain mode",
			give: func(s *HTTPStack) { s.H2.GoAway.Drain = -1 },
			want: "h2: unknown drain mode -1",
		},
		{
			name: "unknown error action",
			give: func(s *HTTPStack) { s.H2.GoAway.OnError = ErrorGoAway + 1 },
			want: "h2: unknown error action 3",
		},
		{
			name: "unknown close action",
			give: func(s *HTTPStack) { s.H2.GoAway.OnClose = CloseGoAwayAlways + 1 },
			want: "h2: unknown close action 3",
		},
		{
			name: "unknown refusal mode",
			give: func(s *HTTPStack) { s.H2.Refused = RefusalH1Only + 1 },
			want: "h2: unknown refusal mode 3",
		},
		{
			name: "unknown h1 version",
			give: func(s *HTTPStack) { s.H1.Version = H1Version10 + 1 },
			want: "h1: unknown version 2",
		},
		{
			name: "unknown body write",
			give: func(s *HTTPStack) { s.H1.BodyWrite = BodyRecordApart + 1 },
			want: "h1: unknown body write 3",
		},
		{
			name: "negative h2 idle ping",
			give: func(s *HTTPStack) { s.H2.Idle = &H2Idle{Ping: -time.Second} },
			want: "h2: negative idle ping -1s",
		},
		{
			name: "negative idle timeout",
			give: func(s *HTTPStack) { s.Conn.IdleTimeout = -time.Second },
			want: "conn: negative idle timeout -1s",
		},
		{
			name: "negative keep-alive",
			give: func(s *HTTPStack) { s.Conn.TCPKeepAlive = -time.Second },
			want: "conn: negative TCP keep-alive -1s",
		},
		{
			name: "negative error linger",
			give: func(s *HTTPStack) { s.H2.GoAway.ErrorLinger = -time.Second },
			want: "h2: negative error linger -1s",
		},
		{
			name: "negative probe interval",
			give: func(s *HTTPStack) { s.Conn.ProbeInterval = -time.Second },
			want: "conn: negative TCP keep-alive probe interval -1s",
		},
		{
			name: "negative user timeout",
			give: func(s *HTTPStack) { s.Conn.TCPUserTimeout = -1 },
			want: "conn: negative TCP user timeout -1ns",
		},
		{
			name: "probe interval without a keep-alive",
			give: func(s *HTTPStack) { s.Conn.TCPKeepAlive = 0 },
			want: "conn: a TCP keep-alive probe interval without a TCP keep-alive",
		},
		{
			name: "unknown header spelling",
			give: func(s *HTTPStack) { s.Spelling = SpellingDotNet6 + 1 },
			want: "unknown header spelling 3",
		},
		{
			name: "unknown retry mode",
			give: func(s *HTTPStack) { s.Conn.Retry.H1Stale.Mode = RetryNoBody + 1 },
			want: "conn: retry h1 stale: unknown mode 4",
		},
		{
			name: "negative resend max",
			give: func(s *HTTPStack) { s.Conn.Retry.ConnError.Max = -1 },
			want: "conn: retry conn error: negative max -1",
		},
		{
			name: "resend max with no mode",
			give: func(s *HTTPStack) { s.Conn.Retry.H2Stale = Resend{Max: 2} },
			want: "conn: retry h2 stale: max 2 with no mode",
		},
		{
			name: "unknown idle check",
			give: func(s *HTTPStack) { s.Conn.IdleCheck = IdleOnRequest + 1 },
			want: "conn: unknown idle check 3",
		},
		{
			name: "idle check with nothing kept idle",
			give: func(s *HTTPStack) { s.Conn.IdleTimeout = 0 },
			want: "conn: idle check without an idle timeout",
		},
		{
			name: "h2 idle timeout that never comes",
			give: func(s *HTTPStack) { s.H2.Idle.NoTimeout = true },
			want: "h2: idle timeout 2m50s under NoTimeout",
		},
		{
			name: "negative h2 idle ping timeout",
			give: func(s *HTTPStack) { s.H2.Idle.PingTimeout = -time.Second },
			want: "h2: negative idle ping timeout -1s",
		},
		{
			name: "h2 idle ping timeout without a ping",
			give: func(s *HTTPStack) { s.H2.Idle.Ping, s.H2.Idle.RequestPing = 0, 0 },
			want: "h2: idle ping timeout without an idle ping",
		},
		{
			name: "negative max attempts",
			give: func(s *HTTPStack) { s.Conn.Retry.MaxAttempts = -1 },
			want: "conn: retry max attempts: negative -1",
		},
		{
			name: "resend max under max attempts",
			give: func(s *HTTPStack) { s.Conn.Retry.MaxAttempts = 10 },
			want: "conn: retry h1 stale: max 3 under max attempts 10",
		},
		{
			name: "EOF only over h2",
			give: func(s *HTTPStack) { s.Conn.Retry.H2New.EOFOnly = true },
			want: "conn: retry h2 new: EOF only applies to HTTP/1",
		},
		{
			name: "EOF only with no mode",
			give: func(s *HTTPStack) { s.Conn.Retry.H1New = Resend{EOFOnly: true} },
			want: "conn: retry h1 new: EOF only with no mode",
		},
		{
			name: "conn error causes with no mode",
			give: func(s *HTTPStack) { s.Conn.Retry.ConnError = Resend{} },
			want: "conn: retry conn error: causes with no mode",
		},
		{
			name: "unknown conn error cause",
			give: func(s *HTTPStack) { s.Conn.Retry.ConnErrorCauses[0] = CausePush + 1 },
			want: "conn: retry conn error: unknown cause 28",
		},
		{
			name: "conn error cause twice",
			give: func(s *HTTPStack) { s.Conn.Retry.ConnErrorCauses[0] = CauseFrameSize },
			want: "conn: retry conn error: cause 1 appears twice",
		},
		{
			name: "unknown data write",
			give: func(s *HTTPStack) { s.H2.Writes.Data = DataFilled + 1 },
			want: "h2: unknown data write 3",
		},
		{
			name: "stream window raised two ways",
			give: func(s *HTTPStack) { s.H2.StreamWindowSize = 10 << 20 },
			want: "h2: both a stream window increment and a stream window size",
		},
		{
			name: "stream window size below the initial window",
			give: func(s *HTTPStack) {
				s.H2.StreamWindowIncrement, s.H2.StreamWindowSize = 0, 6291456
			},
			want: "h2: stream window size 6291456 does not raise",
		},
		{
			name: "stream window size that overflows twice over",
			give: func(s *HTTPStack) {
				s.H2.StreamWindowIncrement, s.H2.StreamWindowSize = 0, 1<<30
			},
			want: "h2: stream window size 1073741824 grows a stream's window past 2^31-1",
		},
		{
			name: "uppercase unindexed name",
			give: func(s *HTTPStack) { s.H2.HPACK.NoIndex = []string{"ETag"} },
			want: `h2: hpack: unindexed name "ETag"`,
		},
		{
			name: "close debug with no goaway",
			give: func(s *HTTPStack) { s.H2.GoAway.OnClose = CloseQuiet },
			want: "h2: GOAWAY close debug data under CloseQuiet",
		},
		{
			name: "close debug past a frame",
			give: func(s *HTTPStack) { s.H2.GoAway.CloseDebug = strings.Repeat("x", 1<<14-7) },
			want: "h2: GOAWAY close debug data of 16377 bytes is above 16376",
		},
		{
			name: "unknown caller value",
			give: func(s *HTTPStack) { s.H1.Headers[4].OnCaller = CallerAppend + 1 },
			want: `h1: headers: field "Content-Length" has unknown caller value 3`,
		},
		{
			name: "caller field changes the caller's value",
			give: func(s *HTTPStack) { s.H1.Headers[1].OnCaller = CallerOverride },
			want: `h1: headers: caller field "User-Agent" changes the caller's value`,
		},
		{
			name: "computed field appends",
			give: func(s *HTTPStack) { s.H1.Headers[4].OnCaller = CallerAppend },
			want: `h1: headers: field "Content-Length" appends but is not FieldDefault`,
		},
		{
			name: "error rule's goaway under ErrorClose",
			give: func(s *HTTPStack) { s.H2.GoAway.OnError, s.H2.GoAway.ErrorLinger = ErrorClose, 0 },
			want: "h2: error rule for cause 1: a GOAWAY under ErrorClose",
		},
		{
			name: "error rule ignores what it cannot",
			give: func(s *HTTPStack) {
				s.H2.GoAway.Rules[0] = ErrorRule{Cause: CauseCompression, Action: RuleIgnore}
			},
			want: "h2: error rule for cause 18: the cause cannot be ignored",
		},
		{
			name: "error rule writes a goaway for an ignored cause",
			give: func(s *HTTPStack) { s.H2.GoAway.Rules[3].Debug = "x" },
			want: "h2: error rule for cause 19: a GOAWAY for an ignored cause",
		},
		{
			name: "error rule makes a connection error fatal",
			give: func(s *HTTPStack) { s.H2.GoAway.Rules[0].Action = RuleFatal },
			want: "h2: error rule for cause 1: the cause is a connection error already",
		},
		{
			name: "unknown rule action",
			give: func(s *HTTPStack) { s.H2.GoAway.Rules[0].Action = RuleCancel + 1 },
			want: "h2: error rule for cause 1: unknown action 4",
		},
		{
			name: "unknown refusal mode after no settings",
			give: func(s *HTTPStack) { s.H2.NoSettings = RefusalH1Only + 1 },
			want: "h2: unknown refusal mode 3 after no SETTINGS",
		},
		{
			name: "negative refused max",
			give: func(s *HTTPStack) { s.Conn.Retry.RefusedMax = -1 },
			want: "conn: retry negative refused max -1",
		},
		{
			name: "negative refused limit",
			give: func(s *HTTPStack) { s.Conn.Retry.RefusedLimit = -1 },
			want: "conn: retry negative refused limit -1",
		},
		{
			name: "refused reused only under max attempts",
			give: func(s *HTTPStack) {
				s.Conn.Retry = RetryPolicy{MaxAttempts: 3, RefusedReusedOnly: true}
			},
			want: "conn: retry refused reused only under max attempts 3",
		},
		{
			name: "refused max under max attempts",
			give: func(s *HTTPStack) {
				s.Conn.Retry = RetryPolicy{MaxAttempts: 3, RefusedMax: 2}
			},
			want: "conn: retry refused max 2 under max attempts 3",
		},
		{
			name: "error rule cancels with a code",
			give: func(s *HTTPStack) { s.H2.GoAway.Rules[1].Action = RuleCancel },
			want: "h2: error rule for cause 27: a code or debug data under RuleCancel",
		},
		{
			name: "priority chain without priority",
			give: func(s *HTTPStack) { s.H2.Priority = nil },
			want: "h2: a priority chain without Priority",
		},
		{
			name: "stream update above the window",
			give: func(s *HTTPStack) { s.H2.Flow.StreamUpdate = 6291457 },
			want: "h2: a stream window update after 6291457 octets",
		},
		{
			name: "h2 body headers with a bad name",
			give: func(s *HTTPStack) { s.H2.BodyHeaders[0].Name = "Content-Type" },
			want: "h2: body headers: ",
		},
		{
			name: "caller field that goes by the scheme",
			give: func(s *HTTPStack) { s.H1.Headers[1].Secure = true },
			want: `h1: headers: field "User-Agent" goes by the scheme but is not FieldDefault`,
		},
		{
			name: "secure field with a plain value",
			give: func(s *HTTPStack) { s.H1.Headers[3].Secure, s.H1.Headers[3].Plain = true, "x" },
			want: `h1: headers: field "Accept-Encoding" has a value over http, where it is left out`,
		},
		{
			name: "plain value with a line break",
			give: func(s *HTTPStack) { s.H1.Headers[3].Plain = "x\r\ny" },
			want: `h1: headers: field "Accept-Encoding" has CR, LF or NUL in its value`,
		},
		{
			name: "websocket redirect headers without redirects",
			give: func(s *HTTPStack) { s.WebSocket.Redirects = 0 },
			want: "websocket: headers for a redirect that it does not follow",
		},
		{
			name: "h1 body headers without a kind",
			give: func(s *HTTPStack) { s.H1.BodyHeaders[0].Kind = 0 },
			want: "h1: body headers: ",
		},
		{
			name: "error rule for unknown cause",
			give: func(s *HTTPStack) { s.H2.GoAway.Rules[0].Cause = CausePingTimeout + 1 },
			want: "h2: error rule for cause 29: unknown cause",
		},
		{
			name: "error rule twice",
			give: func(s *HTTPStack) { s.H2.GoAway.Rules[1].Cause = CauseFrameSize },
			want: "h2: error rule for cause 1 appears twice",
		},
		{
			name: "goaway debug past a frame",
			give: func(s *HTTPStack) {
				s.H2.GoAway.Rules[0].Debug = strings.Repeat("x", 1<<14-7)
			},
			want: "h2: error rule for cause 1: debug data of 16377 bytes is above 16376",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := fullHTTPStack()
			tt.give(&s)
			want := "wiredin: http: " + tt.want
			if err := s.Validate(); err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Validate() = %v, want an error starting %q", err, want)
			}
		})
	}
}

func TestHTTPStackCloneSharesNothing(t *testing.T) {
	give := fullHTTPStack()
	got := give.Clone()
	if !reflect.DeepEqual(got, give) {
		t.Fatalf("Clone() = %+v, want %+v", got, give)
	}
	assertDisjoint(t, "HTTPStack", reflect.ValueOf(give), reflect.ValueOf(got))
}

func TestHTTPStackCloneKeepsNil(t *testing.T) {
	give := HTTPStack{H2: minimalH2()}
	if got := give.Clone(); !reflect.DeepEqual(got, give) {
		t.Errorf("Clone() = %+v, want %+v", got, give)
	}
}

// assertDisjoint fails unless a and b are equal values that share no memory. Every pointer
// and slice in a must be set, so a field Clone misses cannot hide behind the fixture.
func assertDisjoint(t *testing.T, path string, a, b reflect.Value) {
	t.Helper()
	switch a.Kind() {
	case reflect.Pointer, reflect.Slice:
		if a.IsNil() || a.Kind() == reflect.Slice && a.Len() == 0 {
			t.Errorf("%s is unset in the fixture", path)
			return
		}
		if a.Pointer() == b.Pointer() {
			t.Errorf("%s is shared by the clone", path)
		}
		if a.Kind() == reflect.Pointer {
			assertDisjoint(t, path, a.Elem(), b.Elem())
			return
		}
		for i := range a.Len() {
			assertDisjoint(t, fmt.Sprintf("%s[%d]", path, i), a.Index(i), b.Index(i))
		}
	case reflect.Struct:
		for i := range a.NumField() {
			assertDisjoint(t, path+"."+a.Type().Field(i).Name, a.Field(i), b.Field(i))
		}
	case reflect.Map, reflect.Interface, reflect.Func, reflect.Chan:
		t.Errorf("%s: assertDisjoint does not handle %s", path, a.Kind())
	}
}

// TestNavigationStacks checks that a navigation differs from the same browser's fetch() only
// in its header templates and stream weight, and that Chrome's waits for no SETTINGS. Safari
// sends no weight.
func TestNavigationStacks(t *testing.T) {
	for _, browser := range []string{
		"chrome", "firefox", "edge", "chrome-android", "safari",
	} {
		t.Run(browser, func(t *testing.T) {
			fetch, ok := HTTPStackByName(browser)
			nav, navOK := HTTPStackByName(browser + "-nav")
			if !ok || !navOK {
				t.Fatalf("HTTPStackByName found %v, %v", ok, navOK)
			}
			if err := nav.Validate(); err != nil {
				t.Fatal(err)
			}
			if fetch.H2.Priority != nil {
				if nav.H2.Priority.Weight <= fetch.H2.Priority.Weight {
					t.Errorf("weight = %d, want above fetch's %d", nav.H2.Priority.Weight,
						fetch.H2.Priority.Weight)
				}
				nav.H2.Priority.Weight = fetch.H2.Priority.Weight
			}
			if nav.H2.Start != StartImmediately {
				t.Errorf("start = %v, want StartImmediately", nav.H2.Start)
			}
			nav.H2.Start = fetch.H2.Start
			nav.H1.Headers, nav.H2.Headers = fetch.H1.Headers, fetch.H2.Headers
			nav.H1.BodyHeaders, nav.H2.BodyHeaders = fetch.H1.BodyHeaders, fetch.H2.BodyHeaders
			if !reflect.DeepEqual(nav, fetch) {
				t.Errorf("stack = %+v, want fetch's %+v", nav, fetch)
			}
		})
	}
}

func TestHTTPStackByNameUnknown(t *testing.T) {
	if s, ok := HTTPStackByName("wget"); ok || !reflect.DeepEqual(s, HTTPStack{}) {
		t.Errorf("HTTPStackByName(wget) = %+v, %v; want none", s, ok)
	}
}

// TestRootHasNoXNet keeps golang.org/x/net out of TLS-only builds: only httpc may import it.
// It lists modules, not import paths, because std vendors its own copy of x/net packages.
func TestRootHasNoXNet(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}{{end}}",
		".").Output()
	if err != nil {
		t.Fatalf("go list -deps .: %v", err)
	}
	for _, mod := range strings.Fields(string(out)) {
		if mod == "golang.org/x/net" {
			t.Fatalf("the root package depends on %s", mod)
		}
	}
}
