package h2

import (
	"encoding/hex"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	_tableSize  = uint32(wiredin.SettingHeaderTableSize)
	_maxStreams = uint32(wiredin.SettingMaxConcurrentStreams)
	_window     = uint32(wiredin.SettingInitialWindowSize)
	_frameSize  = uint32(wiredin.SettingMaxFrameSize)

	_preface  = "PREFACE; SETTINGS"
	_ack      = "SETTINGS ACK"
	_getSent  = "HEADERS 1 END_STREAM END_HEADERS"
	_postSent = "HEADERS 1 END_HEADERS"
)

var (
	_mspa = [4]wiredin.PseudoHeader{
		wiredin.PseudoMethod, wiredin.PseudoScheme, wiredin.PseudoAuthority, wiredin.PseudoPath,
	}
	_mpas = [4]wiredin.PseudoHeader{
		wiredin.PseudoMethod, wiredin.PseudoPath, wiredin.PseudoAuthority, wiredin.PseudoScheme,
	}
	_masp = [4]wiredin.PseudoHeader{
		wiredin.PseudoMethod, wiredin.PseudoAuthority, wiredin.PseudoScheme, wiredin.PseudoPath,
	}
)

func TestPreface(t *testing.T) {
	runScripts(t, []script{
		{
			name:  "an empty SETTINGS",
			stack: plain(),
			want:  []string{_preface},
		},
		{
			name: "settings in the stack's order, unknown ids as given",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Settings = []wiredin.H2Setting{
					{ID: wiredin.SettingNoRFC7540Priorities, Value: 1},
					{ID: wiredin.SettingHeaderTableSize, Value: 65536},
					{ID: 0x7a, Value: 3},
				}
			}),
			want: []string{
				"PREFACE; SETTINGS NO_RFC7540_PRIORITIES=1 HEADER_TABLE_SIZE=65536 0x7a=3",
			},
		},
		{
			name: "the connection window, then PRIORITY frames, in one write",
			stack: plain(func(s *wiredin.H2Stack) {
				s.ConnWindowIncrement = 12517377
				s.PriorityFrames = []wiredin.H2PriorityFrame{
					{StreamID: 3, Priority: wiredin.H2Priority{Weight: 200}},
					{StreamID: 5, Priority: wiredin.H2Priority{Weight: 100}},
					{StreamID: 7, Priority: wiredin.H2Priority{}},
					{StreamID: 9, Priority: wiredin.H2Priority{StreamDep: 7, Exclusive: true}},
				}
			}),
			want: []string{
				"PREFACE; SETTINGS; WINDOW_UPDATE 0 +12517377; PRIORITY 3 dep=0 w=200; " +
					"PRIORITY 5 dep=0 w=100; PRIORITY 7 dep=0 w=0; PRIORITY 9 dep=7 w=0 excl",
			},
		},
	})
}

// TestReferenceFlights checks the machine against what a separate client wrote for four
// profiles, captured as TLS records at a local h2 server: the preface's write,
// then the client's writes for GET / once the server sent an empty SETTINGS. That client
// writes its frames with x/net's Framer, which ties this package's writers to it.
func TestReferenceFlights(t *testing.T) {
	dotnet := func(carry bool) wiredin.H2Stack {
		return wiredin.H2Stack{
			Settings: []wiredin.H2Setting{
				{ID: wiredin.SettingEnablePush, Value: 0},
				{ID: wiredin.SettingInitialWindowSize, Value: 65535},
			},
			ConnWindowIncrement: 67043329,
			FirstStreamID:       1,
			PseudoOrder:         _mspa,
			HPACK: wiredin.HPACKPolicy{
				Huffman:     wiredin.HuffmanNever,
				IndexStatic: wiredin.StaticSpan(1, 14),
				Insert:      wiredin.InsertNone,
			},
			Start: wiredin.StartAfterSettings,
			Flow: wiredin.FlowPolicy{
				UpdateDivisor: 8, Growth: &wiredin.WindowGrowth{Max: 16 << 20},
			},
			Ping: &wiredin.RTTProbe{
				Burst:             4,
				Interval:          2 * time.Second,
				Payload:           wiredin.PayloadCountDown,
				CarryWindowUpdate: carry,
			},
			GoAway:  wiredin.GoAwayPolicy{Drain: wiredin.DrainClose},
			Refused: wiredin.RefusalNoALPN,
		}
	}
	okhttp := wiredin.H2Stack{
		Settings: []wiredin.H2Setting{
			{ID: wiredin.SettingInitialWindowSize, Value: 16 << 20},
		},
		ConnWindowIncrement: 16711681,
		FirstStreamID:       3,
		PseudoOrder:         _mpas,
		HPACK: wiredin.HPACKPolicy{
			Huffman:     wiredin.HuffmanShorter,
			IndexStatic: wiredin.StaticSpan(2, 7),
			Insert:      wiredin.InsertRegular,
		},
		GoAway: wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAwayAndResets},
	}
	chrome := wiredin.H2Stack{
		Settings: []wiredin.H2Setting{
			{ID: wiredin.SettingHeaderTableSize, Value: 65536},
			{ID: wiredin.SettingEnablePush, Value: 0},
			{ID: wiredin.SettingInitialWindowSize, Value: 6291456},
			{ID: wiredin.SettingMaxHeaderListSize, Value: 262144},
		},
		ConnWindowIncrement: 15663105,
		FirstStreamID:       1,
		PseudoOrder:         _masp,
		Priority:            &wiredin.H2Priority{Exclusive: true, Weight: 255},
		Headers: wiredin.HeaderTemplate{
			{Name: "priority", Value: "u=0, i", Kind: wiredin.FieldDefault},
		},
		HPACK: wiredin.HPACKPolicy{
			Huffman:     wiredin.HuffmanShorter,
			IndexStatic: wiredin.StaticSpan(1, 61),
			Insert:      wiredin.InsertRegular,
		},
	}
	const dotnetPreface = "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a" +
		"00000c04000000000000020000000000040000ffff" + "00000408000000000003ff0001"

	tests := []struct {
		name      string
		stack     wiredin.H2Stack
		authority string
		want      []string // hex, one per socket write
	}{
		{
			name:      "radarr, .NET 8",
			stack:     dotnet(true),
			authority: "localhost:64858",
			want: []string{
				dotnetPreface,
				"000000040100000000",
				"0000140105000000018287010f6c6f63616c686f73743a363438353884",
			},
		},
		{
			name:      "sonarr, .NET 6",
			stack:     dotnet(false),
			authority: "localhost:64861",
			want: []string{
				dotnetPreface,
				"000000040100000000",
				"0000140105000000018287010f6c6f63616c686f73743a363438363184",
			},
		},
		{
			name:      "nzbhydra2, OkHttp",
			stack:     okhttp,
			authority: "localhost:64864",
			want: []string{
				"505249202a20485454502f322e300d0a0d0a534d0d0a0d0a" +
					"000006040000000000000401000000" + "000004080000000000" + "00ff0001",
				"0000100105000000038284418ba0e41d139d09b8e34f38d787",
				"000000040100000000",
			},
		},
		{
			name:      "chrome",
			stack:     chrome,
			authority: "localhost:64867",
			want: []string{
				"505249202a20485454502f322e300d0a0d0a534d0d0a0d0a" +
					"00001804000000000000010001000000020000000000040060000000060004000000" +
					"000408000000000000ef0001",
				"00002301250000000180000000ff82418ba0e41d139d09b8e34f38ef87844086aec31ec327" +
					"d785b6007d286f",
				"000000040100000000",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, tt.stack)
			req := get("/")
			req.Authority = tt.authority
			h.run(openReq(req), recv(settings()))
			got := make([]string, 0, len(h.raw))
			for _, w := range h.raw {
				got = append(got, hex.EncodeToString(w))
			}
			assertLines(t, "writes", got, tt.want)
		})
	}
}

func TestStart(t *testing.T) {
	afterSettings := plain(func(s *wiredin.H2Stack) { s.Start = wiredin.StartAfterSettings })
	runScripts(t, []script{
		{
			name:  "StartAfterSettings holds requests until SETTINGS, then sends in open order",
			stack: afterSettings,
			give:  []step{openReq(get("/a")), openReq(get("/b")), recv(settings())},
			want: []string{
				_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS",
			},
			wantEvents: []string{"open 1", "open 3", "credit 0", "credit 1", "credit 3"},
		},
		{
			name:       "StartAfterSettings sends a request after SETTINGS at once",
			stack:      afterSettings,
			give:       []step{recv(settings()), openReq(get("/"))},
			want:       []string{_preface, _ack, _getSent},
			wantEvents: []string{"credit 0", "open 1"},
		},
		{
			name:  "a request reset while held never goes out",
			stack: afterSettings,
			give: []step{
				openReq(get("/a")), openReq(get("/b")), resetStream(1, wire.ErrCodeCancel),
				recv(settings()),
			},
			want:       []string{_preface, _ack, "HEADERS 3 END_STREAM END_HEADERS"},
			wantEvents: []string{"open 1", "open 3", "closed 1", "credit 0", "credit 3"},
		},
		{
			name:       "StartImmediately sends before SETTINGS",
			stack:      plain(),
			give:       []step{openReq(get("/")), recv(settings())},
			want:       []string{_preface, _getSent, _ack},
			wantEvents: []string{"open 1", "credit 0"},
		},
		{
			name:  "a request past the server's stream limit waits for a slot",
			stack: plain(),
			give: []step{
				recv(settings(_maxStreams, 1)),
				openReq(get("/a")), openReq(get("/b")),
				recv(head(1, "200", true)),
			},
			want: []string{_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS"},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "head 1 200 [] end", "closed 1", "credit 3",
			},
		},
		{
			name: "ids start at FirstStreamID and run out at 2^31-1",
			stack: plain(func(s *wiredin.H2Stack) {
				s.FirstStreamID = 1<<31 - 3
			}),
			give: []step{
				recv(settings()), openReq(get("/")), expectAdmission(), openReq(get("/")),
				expectAdmission(), openReq(get("/")),
			},
			want: []string{
				_preface, _ack, "HEADERS 2147483645 END_STREAM END_HEADERS",
				"HEADERS 2147483647 END_STREAM END_HEADERS",
			},
			wantEvents: []string{
				"credit 0", "open 2147483645", "accepting=true max=4294967295",
				"open 2147483647", "accepting=false max=4294967295", "open: no-ids",
			},
		},
	})
}

func TestRequestWithPreface(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.ConnWindowIncrement = 15663105
		s.Writes.RequestWithPreface = true
	})
	const preface = "PREFACE; SETTINGS; WINDOW_UPDATE 0 +15663105"
	runScripts(t, []script{
		{
			name:  "nothing goes out before the first request",
			stack: stack,
		},
		{
			name:       "the first HEADERS share the preface's write",
			stack:      stack,
			give:       []step{openReq(get("/a")), openReq(get("/b"))},
			want:       []string{preface + "; " + _getSent, "HEADERS 3 END_STREAM END_HEADERS"},
			wantEvents: []string{"open 1", "open 3"},
		},
		{
			name:       "an ACK sent before the first request joins that write",
			stack:      stack,
			give:       []step{recv(settings()), openReq(get("/a"))},
			want:       []string{preface + "; " + _ack + "; " + _getSent},
			wantEvents: []string{"credit 0", "open 1"},
		},
		{
			name:       "closing before any request sends the preface",
			stack:      stack,
			give:       []step{closeConn()},
			want:       []string{preface},
			wantEvents: []string{"ended closed"},
		},
	})
}

func TestHeadersWithBody(t *testing.T) {
	held := plain(func(s *wiredin.H2Stack) { s.Writes.HeadersWithBody = true })
	dotNet := plain(func(s *wiredin.H2Stack) {
		s.Writes.HeadersWithBody = true
		s.EndStreamAlone = true
	})
	okHTTP := plain(func(s *wiredin.H2Stack) {
		s.Writes = wiredin.H2Writes{RequestWithPreface: true, HeadersWithBody: true}
	})
	runScripts(t, []script{
		{
			name:       "a request's HEADERS share its first DATA's write",
			stack:      held,
			give:       []step{recv(settings()), openReq(post(1024)), sendData(1, 1024, true)},
			want:       []string{_preface, _ack, _postSent + "; DATA 1 1024 END_STREAM"},
			wantEvents: []string{"credit 0", "open 1", "sent 1 1024 end"},
		},
		{
			name:  "with EndStreamAlone the empty END_STREAM frame joins them",
			stack: dotNet,
			give:  []step{recv(settings()), openReq(post(1024)), sendData(1, 1024, true)},
			want: []string{
				_preface, _ack, _postSent + "; DATA 1 1024; DATA 1 0 END_STREAM",
			},
			wantEvents: []string{"credit 0", "open 1", "sent 1 1024 end"},
		},
		{
			name:  "a SETTINGS ACK takes waiting HEADERS along",
			stack: held,
			give: []step{
				openReq(post(10)), recv(settings()), mark("send"), sendData(1, 10, true),
			},
			want: []string{
				_preface, _postSent + "; " + _ack, "-- send", "DATA 1 10 END_STREAM",
			},
			wantEvents: []string{"open 1", "credit 0", "sent 1 10 end"},
		},
		{
			name:  "a PING ACK takes them along",
			stack: held,
			give: []step{
				recv(settings()), openReq(post(10)), mark("ping"), recv(inPing{}),
				mark("send"), sendData(1, 10, true),
			},
			want: []string{
				_preface, _ack, "-- ping", _postSent + "; PING ACK 0000000000000000",
				"-- send", "DATA 1 10 END_STREAM",
			},
			wantEvents: []string{"credit 0", "open 1", "sent 1 10 end"},
		},
		{
			name:  "a request without a body takes them along",
			stack: held,
			give: []step{
				recv(settings()), openReq(post(10)), mark("get"), openReq(get("/")),
				mark("send"), sendData(1, 10, true),
			},
			want: []string{
				_preface, _ack, "-- get", _postSent + "; HEADERS 3 END_STREAM END_HEADERS",
				"-- send", "DATA 1 10 END_STREAM",
			},
			wantEvents: []string{"credit 0", "open 1", "open 3", "sent 1 10 end"},
		},
		{
			name:  "a send the windows refuse lets them go alone",
			stack: held,
			give: []step{
				recv(settings(_window, 0)), openReq(post(10)), mark("send"), sendData(1, 10, true),
			},
			want:       []string{_preface, _ack, "-- send", _postSent},
			wantEvents: []string{"credit 0", "open 1", "sent 1 0"},
		},
		{
			name:  "a reset lets them go with its RST_STREAM",
			stack: held,
			give: []step{
				recv(settings()), openReq(post(10)), resetStream(1, wire.ErrCodeCancel),
			},
			want:       []string{_preface, _ack, _postSent + "; RST_STREAM 1 CANCEL"},
			wantEvents: []string{"credit 0", "open 1", "closed 1"},
		},
		{
			name:       "a request without a body goes out at once",
			stack:      held,
			give:       []step{recv(settings()), openReq(get("/"))},
			want:       []string{_preface, _ack, _getSent},
			wantEvents: []string{"credit 0", "open 1"},
		},
		{
			name:  "a first POST joins the preface's write under RequestWithPreface",
			stack: okHTTP,
			give:  []step{openReq(post(10)), mark("send"), sendData(1, 10, true)},
			want: []string{
				"-- send", _preface + "; " + _postSent + "; DATA 1 10 END_STREAM",
			},
			wantEvents: []string{"open 1", "sent 1 10 end"},
		},
	})
}

func TestDataBuffered(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.Writes = wiredin.H2Writes{HeadersWithBody: true, Data: wiredin.DataBuffered}
		s.EndStreamAlone = true
	})
	runScripts(t, []script{
		{
			name:  "chunks wait for the body's end",
			stack: stack,
			give: []step{
				recv(settings()), openReq(post(-1)), sendData(1, 10, false),
				sendData(1, 20, false), mark("end"), sendData(1, 0, true),
			},
			want: []string{
				_preface, _ack, "-- end",
				_postSent + "; DATA 1 10; DATA 1 20; DATA 1 0 END_STREAM",
			},
			wantEvents: []string{"credit 0", "open 1", "sent 1 10", "sent 1 20", "sent 1 0 end"},
		},
		{
			name:  "a PING ACK takes them along",
			stack: stack,
			give: []step{
				recv(settings()), openReq(post(-1)), sendData(1, 10, false), mark("ping"),
				recv(inPing{}), mark("send"), sendData(1, 20, false), mark("end"),
				sendData(1, 0, true),
			},
			want: []string{
				_preface, _ack, "-- ping", _postSent + "; DATA 1 10; PING ACK 0000000000000000",
				"-- send", "-- end", "DATA 1 20; DATA 1 0 END_STREAM",
			},
			wantEvents: []string{"credit 0", "open 1", "sent 1 10", "sent 1 20", "sent 1 0 end"},
		},
		{
			// .NET 9 wrote HEADERS and three DATA frames when the fourth came.
			name:  "a frame that would fill 32 KiB sends what waits",
			stack: stack,
			give: []step{
				recv(settings()), openReq(post(-1)), sendData(1, 10000, false),
				sendData(1, 10000, false), sendData(1, 10000, false), mark("fourth"),
				sendData(1, 10000, false), mark("end"), sendData(1, 0, true),
			},
			want: []string{
				_preface, _ack, "-- fourth",
				_postSent + "; DATA 1 10000; DATA 1 10000; DATA 1 10000",
				"-- end", "DATA 1 10000; DATA 1 0 END_STREAM",
			},
			wantEvents: []string{
				"credit 0", "open 1", "sent 1 10000", "sent 1 10000", "sent 1 10000",
				"sent 1 10000", "sent 1 0 end",
			},
		},
		{
			name:  "a spent window sends what waits",
			stack: stack,
			give: []step{
				recv(settings(_window, 30)), openReq(post(-1)), sendData(1, 10, false),
				mark("spend"), sendData(1, 40, false),
			},
			want: []string{
				_preface, _ack, "-- spend", _postSent + "; DATA 1 10; DATA 1 20",
			},
			wantEvents: []string{"credit 0", "open 1", "sent 1 10", "sent 1 20"},
		},
		{
			name: "without it each send is a write",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Writes.HeadersWithBody = true
			}),
			give: []step{
				recv(settings()), openReq(post(-1)), sendData(1, 10, false),
				sendData(1, 20, false),
			},
			want:       []string{_preface, _ack, _postSent + "; DATA 1 10", "DATA 1 20"},
			wantEvents: []string{"credit 0", "open 1", "sent 1 10", "sent 1 20"},
		},
	})
}

// TestStreamWindowSize checks curl's two WINDOW_UPDATEs per stream against the increments
// its captures hold: they leave with the next frame read, or soon without one.
// TestOpenSlow checks a request whose body is not ready, as on the lab's port 8487.
func TestOpenSlow(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.Writes = wiredin.H2Writes{
			RequestWithPreface: true, HeadersWithBody: true, Data: wiredin.DataFilled,
		}
	})
	openSlow := func(h *harness) {
		if _, err := h.m.openSlow(h.now, post(10)); err != nil {
			h.t.Fatal(err)
		}
	}
	const second = "HEADERS 3 END_HEADERS; DATA 3 10 END_STREAM"
	runScripts(t, []script{
		{
			name:  "the SETTINGS ACK takes the HEADERS along",
			stack: stack,
			give:  []step{openSlow, mark("settings"), recv(settings()), sendData(1, 10, true)},
			want: []string{
				_preface, "-- settings", _postSent + "; " + _ack, "DATA 1 10 END_STREAM",
			},
			wantEvents: []string{"credit 0", "sent 1 10 end"},
		},
		{
			name:       "HEADERS do not wait when it went before them",
			stack:      stack,
			give:       []step{recv(settings()), openSlow, mark("body"), sendData(1, 10, true)},
			want:       []string{_preface + "; " + _ack, _postSent, "-- body", "DATA 1 10 END_STREAM"},
			wantEvents: []string{"credit 0", "sent 1 10 end"},
		},
		{
			name:  "on a used connection they wait for the body",
			stack: stack,
			give: []step{
				openReq(get("/")), recv(settings()), openSlow, mark("body"), sendData(3, 10, true),
			},
			want:       []string{_preface + "; " + _getSent, _ack, "-- body", second},
			wantEvents: []string{"open 1", "credit 0", "sent 3 10 end"},
		},
	})
}

// TestFlowErrorRules checks the rules over windows: what a stack ignores goes on, and
// ErrorRule.Debug's placeholders are filled in.
func TestFlowErrorRules(t *testing.T) {
	rules := func(rs ...wiredin.ErrorRule) wiredin.H2Stack {
		return plain(func(s *wiredin.H2Stack) {
			s.GoAway.OnError = wiredin.ErrorGoAway
			s.GoAway.Rules = rs
		})
	}
	grow := func(id uint32) step { return recv(inWindowUpdate{id: id, increment: _maxWindow}) }
	const debug = "{delta} on {window}"
	runScripts(t, []script{
		{
			name:       "a connection window past 2^31-1 names its numbers",
			stack:      rules(wiredin.ErrorRule{Cause: wiredin.CauseConnWindow, Debug: debug}),
			give:       []step{recv(settings()), grow(0)},
			want:       []string{_preface, _ack, `GOAWAY 0 FLOW_CONTROL_ERROR debug="2147483647 on 65535"`},
			wantEvents: []string{"credit 0", "ended conn-error FLOW_CONTROL_ERROR"},
		},
		{
			name:  "DATA past the connection window names its numbers",
			stack: rules(wiredin.ErrorRule{Cause: wiredin.CauseConnData, Debug: debug}),
			give:  []step{recv(settings()), recv(data(1, 65530, false)), recv(data(1, 16384, false))},
			want: []string{
				_preface, _ack, "WINDOW_UPDATE 0 +65530",
			},
			wantEvents: []string{"credit 0"},
		},
		{
			name: "ignored windows keep growing",
			stack: rules(
				wiredin.ErrorRule{Cause: wiredin.CauseConnWindow, Action: wiredin.RuleIgnore},
				wiredin.ErrorRule{Cause: wiredin.CauseStreamWindow, Action: wiredin.RuleIgnore},
			),
			give: []step{
				recv(settings()), openReq(post(10)), grow(0), grow(1), sendData(1, 10, true),
			},
			want:       []string{_preface, _ack, _postSent, "DATA 1 10 END_STREAM"},
			wantEvents: []string{"credit 0", "open 1", "credit 0", "credit 1", "sent 1 10 end"},
		},
		{
			name:       "a stream whose request ended still resets over its window",
			stack:      rules(),
			give:       []step{recv(settings()), openReq(get("/")), grow(1)},
			want:       []string{_preface, _ack, _getSent, "RST_STREAM 1 FLOW_CONTROL_ERROR"},
			wantEvents: []string{"credit 0", "open 1", "failed 1 stream-error 1 FLOW_CONTROL_ERROR remote=false"},
		},
		{
			name: "RuleFatal ends the connection over it",
			stack: rules(wiredin.ErrorRule{
				Cause: wiredin.CauseStreamWindow, Action: wiredin.RuleFatal, Debug: "overflow",
			}),
			give: []step{recv(settings()), openReq(get("/")), grow(1)},
			want: []string{
				_preface, _ack, _getSent, `GOAWAY 0 FLOW_CONTROL_ERROR debug="overflow"`,
			},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 conn-error FLOW_CONTROL_ERROR",
				"ended conn-error FLOW_CONTROL_ERROR",
			},
		},
		{
			name: "SETTINGS a stack ignores are dropped alone",
			stack: rules(
				wiredin.ErrorRule{Cause: wiredin.CauseWindowSetting, Action: wiredin.RuleIgnore},
				wiredin.ErrorRule{Cause: wiredin.CauseFrameSizeSetting, Action: wiredin.RuleIgnore},
			),
			give: []step{
				recv(settings(
					uint32(wiredin.SettingInitialWindowSize), 1<<31,
					uint32(wiredin.SettingMaxFrameSize), 1,
					uint32(wiredin.SettingInitialWindowSize), 4,
				)),
				openReq(post(10)), sendData(1, 10, true),
			},
			want:       []string{_preface, _ack, _postSent, "DATA 1 4"},
			wantEvents: []string{"credit 0", "open 1", "sent 1 4"},
		},
	})
}

func TestStreamWindowSize(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.Settings = []wiredin.H2Setting{{ID: wiredin.SettingInitialWindowSize, Value: 65536}}
		s.StreamWindowSize = 10 << 20
		s.Writes = wiredin.H2Writes{RequestWithPreface: true, HeadersWithBody: true}
	})
	const (
		preface = _preface + " INITIAL_WINDOW_SIZE=65536"
		first   = "WINDOW_UPDATE 1 +10420225; WINDOW_UPDATE 1 +10420225"
	)
	runScripts(t, []script{
		{
			name:  "against 65535 before the server acknowledged our SETTINGS",
			stack: stack,
			give: []step{
				openReq(get("/")), expectDeadline(), recv(settings()), expectDeadline(),
			},
			want:       []string{preface + "; " + _getSent, _ack + "; " + first},
			wantEvents: []string{"open 1", "deadline 500µs", "credit 0", "deadline none"},
		},
		{
			name:  "without a frame from the server",
			stack: stack,
			give: []step{
				openReq(get("/")), wait(_raiseDelay), tickNow(), expectDeadline(),
				mark("settings"), recv(settings()),
			},
			want:       []string{preface + "; " + _getSent, first, "-- settings", _ack},
			wantEvents: []string{"open 1", "deadline none", "credit 0"},
		},
		{
			name:  "against our own window after it, once per stream",
			stack: stack,
			give: []step{
				openReq(get("/")), recv(settings()), recv(inSettings{ack: true}),
				openReq(get("/")), recv(head(3, "200", false)), recv(data(3, 1, false)),
			},
			want: []string{
				preface + "; " + _getSent, _ack + "; " + first,
				"HEADERS 3 END_STREAM END_HEADERS",
				"WINDOW_UPDATE 3 +10420224; WINDOW_UPDATE 3 +10420224",
			},
			wantEvents: []string{"open 1", "credit 0", "open 3", "head 3 200 []", "data 3 1"},
		},
		{
			name:  "before the connection ends over a first frame that is not SETTINGS",
			stack: func() wiredin.H2Stack { s := stack; s.GoAway.OnError = wiredin.ErrorGoAway; return s }(),
			give:  []step{openReq(get("/")), recv(head(1, "200", false))},
			want:  []string{preface + "; " + _getSent, first, "GOAWAY 0 PROTOCOL_ERROR"},
			wantEvents: []string{
				"open 1", "failed 1 conn-error PROTOCOL_ERROR", "ended conn-error PROTOCOL_ERROR",
			},
		},
		{
			name:  "not while the HEADERS wait for their body",
			stack: stack,
			give: []step{
				openReq(post(10)), expectDeadline(), sendData(1, 10, true), expectDeadline(),
			},
			want:       []string{preface + "; " + _postSent + "; DATA 1 10 END_STREAM"},
			wantEvents: []string{"open 1", "deadline none", "sent 1 10 end", "deadline 500µs"},
		},
		{
			name:  "not on a stream that frame ended, nor on a closed connection",
			stack: stack,
			give: []step{
				openReq(get("/")), recv(settings()), openReq(get("/")),
				recv(head(3, "200", true)), openReq(get("/")), closeConn(), expectDeadline(),
			},
			want: []string{
				preface + "; " + _getSent, _ack + "; " + first,
				"HEADERS 3 END_STREAM END_HEADERS", "HEADERS 5 END_STREAM END_HEADERS",
			},
			wantEvents: []string{
				"open 1", "credit 0", "open 3", "head 3 200 [] end", "closed 3", "open 5",
				"failed 1 closed", "failed 5 closed", "ended closed", "deadline none",
			},
		},
	})
}

func TestHeaderBlock(t *testing.T) {
	big := strings.Repeat("a", 40000)
	tests := []struct {
		name       string
		stack      wiredin.H2Stack
		give       []step
		want       []string // the writes after the preface's
		wantBlocks []string
	}{
		{
			name:  "pseudo-fields in the stack's order",
			stack: plain(func(s *wiredin.H2Stack) { s.PseudoOrder = _mpas }),
			give:  []step{openReq(get("/x?y=1"))},
			want:  []string{_getSent},
			wantBlocks: []string{
				"1 :method=GET :path=/x?y=1 :authority=example.com :scheme=https",
			},
		},
		{
			name:       "an empty path is /",
			stack:      plain(),
			give:       []step{openReq(get(""))},
			want:       []string{_getSent},
			wantBlocks: []string{"1 :method=GET :scheme=https :authority=example.com :path=/"},
		},
		{
			name: "the template around the caller's fields, lowercase, connection fields dropped",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Headers = wiredin.HeaderTemplate{
					{Name: "user-agent", Value: "lib/1", Kind: wiredin.FieldDefault},
					{Kind: wiredin.FieldCaller},
					{Name: "content-length", Kind: wiredin.FieldComputed},
					{Name: "priority", Value: "u=0, i", Kind: wiredin.FieldDefault},
				}
			}),
			give: []step{openReq(&wire.Request{
				Method:    "POST",
				Scheme:    "https",
				Authority: _authority,
				Path:      "/upload",
				Header: fields("Accept", "*/*", "Connection", "keep-alive",
					"Host", "other.example", "X-Trace", "1"),
				Body:          func() (io.ReadCloser, error) { return nil, nil },
				ContentLength: 5,
			})},
			want: []string{_postSent},
			wantBlocks: []string{
				"1 :method=POST :scheme=https :authority=other.example :path=/upload " +
					"user-agent=lib/1 accept=*/* x-trace=1 content-length=5 priority=u=0, i",
			},
		},
		{
			name:  "a POST with no body states length 0",
			stack: plain(),
			give: []step{openReq(&wire.Request{
				Method: "POST", Scheme: "https", Authority: _authority, Path: "/",
			})},
			want: []string{_getSent},
			wantBlocks: []string{
				"1 :method=POST :scheme=https :authority=example.com :path=/ content-length=0",
			},
		},
		{
			name:  "a body of unknown length states none",
			stack: plain(),
			give:  []step{openReq(post(-1))},
			want:  []string{_postSent},
			wantBlocks: []string{
				"1 :method=POST :scheme=https :authority=example.com :path=/upload",
			},
		},
		{
			name:  "a block past the max frame size goes on in CONTINUATIONs",
			stack: plain(),
			give: []step{openReq(&wire.Request{
				Method: "GET", Scheme: "https", Authority: _authority, Path: "/",
				Header: fields("x-big", big),
			})},
			want: []string{"HEADERS 1 END_STREAM; CONTINUATION 1; CONTINUATION 1 END_HEADERS"},
			wantBlocks: []string{
				"1 :method=GET :scheme=https :authority=example.com :path=/ x-big=" + big,
			},
		},
		{
			name: "an all-zero priority still sets the flag, and leaves room for its fields",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Priority = &wiredin.H2Priority{}
			}),
			give: []step{openReq(&wire.Request{
				Method: "GET", Scheme: "https", Authority: _authority, Path: "/",
				Header: fields("x-big", big[:16344]),
			})},
			want: []string{
				"HEADERS 1 END_STREAM PRIORITY dep=0 w=0; CONTINUATION 1 END_HEADERS",
			},
			wantBlocks: []string{
				"1 :method=GET :scheme=https :authority=example.com :path=/ x-big=" +
					big[:16344],
			},
		},
		{
			name: "SETTINGS_HEADER_TABLE_SIZE reaches the encoder before the next block",
			stack: plain(func(s *wiredin.H2Stack) {
				s.HPACK = wiredin.HPACKPolicy{
					Huffman: wiredin.HuffmanNever, Insert: wiredin.InsertRegular,
				}
			}),
			give: []step{
				openReq(get("/")), recv(settings(_tableSize, 100)), openReq(get("/")),
			},
			want: []string{_getSent, _ack, "HEADERS 3 END_STREAM END_HEADERS"},
			wantBlocks: []string{
				"1 :method=GET :scheme=https :authority=example.com :path=/",
				"3 size=100 :method=GET :scheme=https :authority=example.com :path=/",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, tt.stack)
			h.run(tt.give...)
			assertLines(t, "writes", h.writes[1:], tt.want)
			assertLines(t, "blocks", h.blocks, tt.wantBlocks)
		})
	}
}

func TestPeerSettings(t *testing.T) {
	runScripts(t, []script{
		{
			name:  "SETTINGS_INITIAL_WINDOW_SIZE moves open streams' windows by the difference",
			stack: plain(),
			give: []step{
				recv(settings(_window, 1000)),
				openReq(post(5000)),
				sendData(1, 2000, false),
				recv(settings(_window, 1500)),
				sendData(1, 1000, false),
				recv(settings(_window, 0)),
				recv(inWindowUpdate{id: 1, increment: 1000}),
				sendData(1, 1000, false),
				recv(inWindowUpdate{id: 1, increment: 600}),
				sendData(1, 1000, false),
			},
			want: []string{
				_preface, _ack, _postSent, "DATA 1 1000", _ack, "DATA 1 500", _ack,
				"DATA 1 100",
			},
			wantEvents: []string{
				"credit 0", "open 1", "sent 1 1000", "credit 0", "sent 1 500", "credit 0",
				"credit 1", "sent 1 0", "credit 1", "sent 1 100",
			},
		},
		{
			name:  "DATA frames stay within SETTINGS_MAX_FRAME_SIZE",
			stack: plain(),
			give: []step{
				recv(settings(_window, 100000, _frameSize, 20000)),
				recv(inWindowUpdate{increment: 100000}),
				openReq(post(50000)),
				sendData(1, 50000, true),
			},
			want: []string{
				_preface, _ack, _postSent,
				"DATA 1 20000; DATA 1 20000; DATA 1 10000 END_STREAM",
			},
			wantEvents: []string{"credit 0", "credit 0", "open 1", "sent 1 50000 end"},
		},
		{
			name:       "SETTINGS_MAX_FRAME_SIZE below 2^14 is a connection error",
			stack:      plain(),
			give:       []step{recv(settings(_frameSize, 16383))},
			want:       []string{_preface},
			wantEvents: []string{"ended conn-error PROTOCOL_ERROR"},
		},
		{
			name:       "SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1 is a connection error",
			stack:      plain(),
			give:       []step{recv(settings(_window, 1<<31))},
			want:       []string{_preface},
			wantEvents: []string{"ended conn-error FLOW_CONTROL_ERROR"},
		},
		{
			name:  "the stream limit is 100 until SETTINGS, unlimited when they set none",
			stack: plain(),
			give: []step{
				expectAdmission(), recv(settings()), expectAdmission(),
				recv(settings(_maxStreams, 50)), expectAdmission(),
			},
			want: []string{_preface, _ack, _ack},
			wantEvents: []string{
				"accepting=true max=100", "credit 0", "accepting=true max=4294967295",
				"credit 0", "accepting=true max=50",
			},
		},
	})
}

func TestSend(t *testing.T) {
	alone := plain(func(s *wiredin.H2Stack) { s.EndStreamAlone = true })
	runScripts(t, []script{
		{
			name:  "a send takes what both windows allow",
			stack: plain(),
			give: []step{
				recv(settings()),
				openReq(post(70000)),
				sendData(1, 70000, true),
				sendData(1, 4465, true),
				recv(inWindowUpdate{increment: 10000}),
				sendData(1, 4465, true),
				recv(inWindowUpdate{id: 1, increment: 4000}),
				sendData(1, 4465, true),
				recv(inWindowUpdate{id: 1, increment: 1000}),
				sendData(1, 465, true),
			},
			want: []string{
				_preface, _ack, _postSent,
				"DATA 1 16384; DATA 1 16384; DATA 1 16384; DATA 1 16383",
				"DATA 1 4000", "DATA 1 465 END_STREAM",
			},
			wantEvents: []string{
				"credit 0", "open 1", "sent 1 65535", "sent 1 0", "credit 0", "sent 1 0",
				"credit 1", "sent 1 4000", "credit 1", "sent 1 465 end",
			},
		},
		{
			name:       "EndStreamAlone ends the body with an empty DATA frame after it",
			stack:      alone,
			give:       []step{recv(settings()), openReq(post(1024)), sendData(1, 1024, true)},
			want:       []string{_preface, _ack, _postSent, "DATA 1 1024; DATA 1 0 END_STREAM"},
			wantEvents: []string{"credit 0", "open 1", "sent 1 1024 end"},
		},
		{
			name:  "EndStreamAlone waits for the whole body",
			stack: alone,
			give: []step{
				recv(settings(_window, 1000)), openReq(post(1024)), sendData(1, 1024, true),
				recv(inWindowUpdate{id: 1, increment: 24}), sendData(1, 24, true),
			},
			want: []string{
				_preface, _ack, _postSent, "DATA 1 1000", "DATA 1 24; DATA 1 0 END_STREAM",
			},
			wantEvents: []string{
				"credit 0", "open 1", "sent 1 1000", "credit 1", "sent 1 24 end",
			},
		},
		{
			name:       "without EndStreamAlone END_STREAM rides the last DATA frame",
			stack:      plain(),
			give:       []step{recv(settings()), openReq(post(1024)), sendData(1, 1024, true)},
			want:       []string{_preface, _ack, _postSent, "DATA 1 1024 END_STREAM"},
			wantEvents: []string{"credit 0", "open 1", "sent 1 1024 end"},
		},
		{
			name:       "an empty send with end is an empty DATA frame",
			stack:      plain(),
			give:       []step{recv(settings()), openReq(post(0)), sendData(1, 0, true)},
			want:       []string{_preface, _ack, _postSent, "DATA 1 0 END_STREAM"},
			wantEvents: []string{"credit 0", "open 1", "sent 1 0 end"},
		},
		{
			name:       "an empty send without end writes nothing",
			stack:      plain(),
			give:       []step{recv(settings()), openReq(post(0)), sendData(1, 0, false)},
			want:       []string{_preface, _ack, _postSent},
			wantEvents: []string{"credit 0", "open 1", "sent 1 0"},
		},
		{
			name:       "a held stream sends nothing",
			stack:      plain(func(s *wiredin.H2Stack) { s.Start = wiredin.StartAfterSettings }),
			give:       []step{openReq(post(10)), sendData(1, 10, true)},
			want:       []string{_preface},
			wantEvents: []string{"open 1", "sent 1 0"},
		},
		{
			name:       "sending after END_STREAM is an error",
			stack:      plain(),
			give:       []step{recv(settings()), openReq(get("/")), sendData(1, 10, false)},
			want:       []string{_preface, _ack, _getSent},
			wantEvents: []string{"credit 0", "open 1", "send 1: stream-closed"},
		},
		{
			name:  "a WINDOW_UPDATE past 2^31-1 on the connection is a connection error",
			stack: plain(),
			give: []step{
				recv(settings()), recv(inWindowUpdate{increment: 1<<31 - 65535}),
			},
			want:       []string{_preface, _ack},
			wantEvents: []string{"credit 0", "ended conn-error FLOW_CONTROL_ERROR"},
		},
		{
			name:  "a WINDOW_UPDATE past 2^31-1 on a stream resets it",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(post(1)),
				recv(inWindowUpdate{id: 1, increment: 1<<31 - 65535}),
			},
			want: []string{_preface, _ack, _postSent, "RST_STREAM 1 FLOW_CONTROL_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 stream-error 1 FLOW_CONTROL_ERROR remote=false",
			},
		},
	})
}

func TestReceiveWindow(t *testing.T) {
	// A connection window this large leaves the connection's own updates out.
	streamOnly := plain(func(s *wiredin.H2Stack) {
		s.ConnWindowIncrement = 67043329
		s.Flow.UpdateDivisor = 8
	})
	// A stream window this large leaves the stream's own updates out.
	connOnly := plain(func(s *wiredin.H2Stack) {
		s.Settings = []wiredin.H2Setting{{ID: wiredin.SettingInitialWindowSize, Value: 1 << 20}}
	})
	runScripts(t, []script{
		{
			name:  "a stream's window returns once 1/UpdateDivisor of it is consumed",
			stack: streamOnly,
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 10000, false)), consume(1, 8190), consume(1, 1),
			},
			want: []string{
				"PREFACE; SETTINGS; WINDOW_UPDATE 0 +67043329", _ack, _getSent,
				"WINDOW_UPDATE 1 +8191",
			},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "data 1 10000"},
		},
		{
			name: "a stream's window returns once StreamUpdate octets of it are consumed",
			stack: plain(func(s *wiredin.H2Stack) {
				s.ConnWindowIncrement = 67043329
				s.Flow.StreamUpdate = 5000
			}),
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 10000, false)), consume(1, 4999), consume(1, 1),
			},
			want: []string{
				"PREFACE; SETTINGS; WINDOW_UPDATE 0 +67043329", _ack, _getSent,
				"WINDOW_UPDATE 1 +5000",
			},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "data 1 10000"},
		},
		{
			name:  "the connection's window returns once half of it is consumed by default",
			stack: connOnly,
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 40000, false)), consume(1, 32766), consume(1, 1),
			},
			want: []string{
				"PREFACE; SETTINGS INITIAL_WINDOW_SIZE=1048576", _ack, _getSent,
				"WINDOW_UPDATE 0 +32767",
			},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "data 1 40000"},
		},
		{
			name:  "a stream whose END_STREAM arrived gets no update while its body goes on",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(post(10)), recv(head(1, "200", false)),
				recv(data(1, 40000, true)), consume(1, 40000),
			},
			want: []string{_preface, _ack, _postSent, "WINDOW_UPDATE 0 +40000"},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 40000 end",
			},
		},
		{
			name: "StreamWindowIncrement raises each stream's window after its HEADERS",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Settings = []wiredin.H2Setting{
					{ID: wiredin.SettingInitialWindowSize, Value: 131072},
				}
				s.ConnWindowIncrement = 12517377
				s.StreamWindowIncrement = 12451840
				s.Flow.UpdateDivisor = 3
			}),
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 4194303, false)), consume(1, 4194303), recv(data(1, 1, false)),
				consume(1, 1),
			},
			want: []string{
				"PREFACE; SETTINGS INITIAL_WINDOW_SIZE=131072; WINDOW_UPDATE 0 +12517377",
				_ack, _getSent + "; WINDOW_UPDATE 1 +12451840",
				"WINDOW_UPDATE 0 +4194304; WINDOW_UPDATE 1 +4194304",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 4194303", "data 1 1",
			},
		},
		{
			name:  "padding returns to both windows at once",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(inData{id: 1, data: []byte("0123456789"), length: 40000}),
			},
			want: []string{
				_preface, _ack, _getSent, "WINDOW_UPDATE 0 +39990; WINDOW_UPDATE 1 +39990",
			},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "data 1 10"},
		},
		{
			name:  "DATA for a stream that is gone returns the connection's window",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				resetStream(1, wire.ErrCodeCancel), recv(data(1, 40000, false)),
			},
			want: []string{
				_preface, _ack, _getSent, "RST_STREAM 1 CANCEL", "WINDOW_UPDATE 0 +40000",
			},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "closed 1"},
		},
		{
			name: "DATA beyond a stream's window resets the stream",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Settings = []wiredin.H2Setting{
					{ID: wiredin.SettingInitialWindowSize, Value: 1000},
				}
			}),
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 1001, false)),
			},
			want: []string{
				"PREFACE; SETTINGS INITIAL_WINDOW_SIZE=1000", _ack, _getSent,
				"RST_STREAM 1 FLOW_CONTROL_ERROR",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []",
				"failed 1 stream-error 1 FLOW_CONTROL_ERROR remote=false",
			},
		},
		{
			name:  "DATA beyond the connection's window ends the connection",
			stack: connOnly,
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 65536, false)),
			},
			want: []string{"PREFACE; SETTINGS INITIAL_WINDOW_SIZE=1048576", _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "failed 1 conn-error FLOW_CONTROL_ERROR",
				"ended conn-error FLOW_CONTROL_ERROR",
			},
		},
		{
			name:  "DATA before the response head resets the stream",
			stack: plain(),
			give:  []step{recv(settings()), openReq(get("/")), recv(data(1, 10, false))},
			want:  []string{_preface, _ack, _getSent, "RST_STREAM 1 PROTOCOL_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 stream-error 1 PROTOCOL_ERROR remote=false",
			},
		},
	})
}

func TestWindowGrowth(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.ConnWindowIncrement = 67043329
		s.Flow = wiredin.FlowPolicy{UpdateDivisor: 8, Growth: &wiredin.WindowGrowth{Max: 200000}}
		s.Ping = &wiredin.RTTProbe{
			Burst: 1, Interval: 2 * time.Second, Payload: wiredin.PayloadCountDown,
		}
	})
	const preface = "PREFACE; SETTINGS; WINDOW_UPDATE 0 +67043329"
	// The probe measures a 100 ms round trip; the first update comes 100 ms after open.
	measured := []step{
		recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
		wait(100 * time.Millisecond), recv(inPing{ack: true, data: _countDown1}),
		recv(data(1, 8191, false)), consume(1, 8191),
	}
	runScripts(t, []script{
		{
			name:  "a window that fills faster than a round trip doubles, up to Max",
			stack: stack,
			give: append(measured,
				wait(time.Millisecond), recv(data(1, 8191, false)), consume(1, 8191),
				wait(time.Millisecond), recv(data(1, 16383, false)), consume(1, 16383),
				wait(time.Millisecond), recv(data(1, 25000, false)), consume(1, 25000),
			),
			want: []string{
				preface, _ack, _getSent, "PING ffffffffffffffff", "WINDOW_UPDATE 1 +8191",
				"WINDOW_UPDATE 1 +73726", "WINDOW_UPDATE 1 +85313", "WINDOW_UPDATE 1 +25000",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 8191", "data 1 8191",
				"data 1 16383", "data 1 25000",
			},
		},
		{
			name:  "a window that a round trip limits stays",
			stack: stack,
			give: append(measured,
				wait(time.Second), recv(data(1, 8191, false)), consume(1, 8191),
			),
			want: []string{
				preface, _ack, _getSent, "PING ffffffffffffffff", "WINDOW_UPDATE 1 +8191",
				"WINDOW_UPDATE 1 +8191",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 8191", "data 1 8191",
			},
		},
		{
			name:  "no window grows before the probe measures a round trip",
			stack: stack,
			give: []step{
				recv(settings()), openReq(get("/")), recv(head(1, "200", false)),
				recv(data(1, 8191, false)), consume(1, 8191),
			},
			want: []string{
				preface, _ack, _getSent, "PING ffffffffffffffff", "WINDOW_UPDATE 1 +8191",
			},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "data 1 8191"},
		},
	})
}

func TestRTTProbe(t *testing.T) {
	probe := func(edit func(p *wiredin.RTTProbe)) wiredin.H2Stack {
		return plain(func(s *wiredin.H2Stack) {
			s.Ping = &wiredin.RTTProbe{
				Burst: 2, Interval: 2 * time.Second, Payload: wiredin.PayloadCountDown,
			}
			edit(s.Ping)
		})
	}
	same := func(*wiredin.RTTProbe) {}
	started := []step{recv(settings()), openReq(get("/"))}
	runScripts(t, []script{
		{
			name:  "a burst, then one per interval, never two in flight",
			stack: probe(same),
			give: append(started,
				recv(head(1, "200", false)),
				recv(data(1, 10, false)),
				recv(inPing{ack: true, data: _countDown1}),
				recv(data(1, 10, false)),
				recv(inPing{ack: true, data: _countDown2}),
				wait(1999*time.Millisecond), recv(data(1, 10, false)), mark("1.999s"),
				wait(time.Millisecond), recv(data(1, 10, false)),
			),
			want: []string{
				_preface, _ack, _getSent, "PING ffffffffffffffff", "PING fffffffffffffffe",
				"-- 1.999s", "PING fffffffffffffffd",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 10", "data 1 10", "data 1 10",
				"data 1 10",
			},
		},
		{
			name: "Burst 0 pings once per interval from the first frame",
			stack: probe(func(p *wiredin.RTTProbe) {
				p.Burst = 0
			}),
			give: append(started,
				recv(head(1, "200", false)),
				recv(inPing{ack: true, data: _countDown1}),
				wait(time.Second), recv(data(1, 10, false)), mark("1s"),
				wait(time.Second), recv(data(1, 10, false)),
			),
			want: []string{
				_preface, _ack, _getSent, "PING ffffffffffffffff", "-- 1s",
				"PING fffffffffffffffe",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 10", "data 1 10",
			},
		},
		{
			name:       "PayloadZero",
			stack:      probe(func(p *wiredin.RTTProbe) { p.Payload = wiredin.PayloadZero }),
			give:       append(started, recv(head(1, "200", false))),
			want:       []string{_preface, _ack, _getSent, "PING 0000000000000000"},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []"},
		},
		{
			name:  "an ACK with another payload leaves the probe in flight",
			stack: probe(same),
			give: append(started,
				recv(head(1, "200", false)),
				recv(inPing{ack: true, data: [8]byte{1}}),
				recv(data(1, 10, false)),
			),
			want:       []string{_preface, _ack, _getSent, "PING ffffffffffffffff"},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 []", "data 1 10"},
		},
		{
			name: "CarryWindowUpdate returns the consumed connection window before each PING",
			stack: probe(func(p *wiredin.RTTProbe) {
				p.CarryWindowUpdate = true
			}),
			give: append(started,
				recv(head(1, "200", false)),
				recv(data(1, 100, false)), consume(1, 100),
				recv(inPing{ack: true, data: _countDown1}),
				recv(data(1, 10, false)),
			),
			want: []string{
				_preface, _ack, _getSent, "PING ffffffffffffffff",
				"WINDOW_UPDATE 0 +100; PING fffffffffffffffe",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 100", "data 1 10",
			},
		},
		{
			name:  "HEADERS probe even when they break a rule, empty DATA never",
			stack: probe(same),
			give: append(started,
				recv(head(1, "200", false)),
				recv(inPing{ack: true, data: _countDown1}),
				recv(data(1, 0, false)), mark("empty DATA"),
				recv(inConnError{
					cause: wiredin.CauseHPACKIndex, code: wire.ErrCodeCompression, inHeaders: true,
				}),
			),
			want: []string{
				_preface, _ack, _getSent, "PING ffffffffffffffff", "-- empty DATA",
				"PING fffffffffffffffe",
			},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "failed 1 conn-error COMPRESSION_ERROR",
				"ended conn-error COMPRESSION_ERROR",
			},
		},
		{
			name:  "the server's PING is acked with its payload",
			stack: plain(),
			give: []step{
				recv(settings()), recv(inPing{data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}),
			},
			want:       []string{_preface, _ack, "PING ACK 0102030405060708"},
			wantEvents: []string{"credit 0"},
		},
	})
}

func TestResponse(t *testing.T) {
	started := []step{recv(settings()), openReq(get("/"))}
	runScripts(t, []script{
		{
			name:  "head, body and trailer",
			stack: plain(),
			give: append(started,
				recv(head(1, "200", false, "content-type", "text/plain")),
				recv(data(1, 5, false)),
				recv(inHeaders{id: 1, fields: fields("x-checksum", "1"), end: true}),
			),
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 [content-type=text/plain]", "data 1 5",
				"trailer 1 [x-checksum=1]", "closed 1",
			},
		},
		{
			name:  "informational heads are skipped",
			stack: plain(),
			give: append(started,
				recv(head(1, "103", false, "link", "</a>")), recv(head(1, "204", true)),
			),
			want:       []string{_preface, _ack, _getSent},
			wantEvents: []string{"credit 0", "open 1", "head 1 204 [] end", "closed 1"},
		},
		{
			name:  "an END_STREAM on an empty DATA frame ends the body",
			stack: plain(),
			give: append(started,
				recv(head(1, "200", false)), recv(data(1, 0, true)),
			),
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []", "data 1 0 end", "closed 1",
			},
		},
		{
			name:  "a malformed :status resets the stream",
			stack: plain(),
			give:  append(started, recv(head(1, "2x0", false))),
			want:  []string{_preface, _ack, _getSent, "RST_STREAM 1 PROTOCOL_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 stream-error 1 PROTOCOL_ERROR remote=false",
			},
		},
		{
			name:  "a trailer without END_STREAM resets the stream",
			stack: plain(),
			give: append(started,
				recv(head(1, "200", false)), recv(inHeaders{id: 1, fields: fields("x", "1")}),
			),
			want: []string{_preface, _ack, _getSent, "RST_STREAM 1 PROTOCOL_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 []",
				"failed 1 stream-error 1 PROTOCOL_ERROR remote=false",
			},
		},
		{
			name:  "the reader's stream error resets that stream",
			stack: plain(),
			give:  append(started, recv(inStreamError{id: 1, code: wire.ErrCodeProtocol})),
			want:  []string{_preface, _ack, _getSent, "RST_STREAM 1 PROTOCOL_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 stream-error 1 PROTOCOL_ERROR remote=false",
			},
		},
		{
			name:       "frames for a stream that never opened are ignored",
			stack:      plain(),
			give:       []step{recv(settings()), recv(head(7, "200", true))},
			want:       []string{_preface, _ack},
			wantEvents: []string{"credit 0"},
		},
	})
}

func TestReset(t *testing.T) {
	started := []step{recv(settings()), openReq(get("/"))}
	runScripts(t, []script{
		{
			name:       "reset writes RST_STREAM and frees the slot",
			stack:      plain(),
			give:       append(started, resetStream(1, wire.ErrCodeCancel)),
			want:       []string{_preface, _ack, _getSent, "RST_STREAM 1 CANCEL"},
			wantEvents: []string{"credit 0", "open 1", "closed 1"},
		},
		{
			name:  "the server's RST_STREAM fails the stream",
			stack: plain(),
			give:  append(started, recv(inRSTStream{id: 1, code: wire.ErrCodeRefusedStream})),
			want:  []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 stream-error 1 REFUSED_STREAM remote=true",
			},
		},
		{
			name:  "a finished stream takes no reset",
			stack: plain(),
			give: append(started,
				recv(head(1, "200", true)), resetStream(1, wire.ErrCodeCancel),
			),
			want:       []string{_preface, _ack, _getSent},
			wantEvents: []string{"credit 0", "open 1", "head 1 200 [] end", "closed 1"},
		},
		{
			name:  "a response that ends first leaves the request body going",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(post(100)), recv(head(1, "200", true)),
				sendData(1, 100, true),
			},
			want: []string{_preface, _ack, _postSent, "DATA 1 100 END_STREAM"},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 [] end", "sent 1 100 end", "closed 1",
			},
		},
	})
}

func TestGoAway(t *testing.T) {
	drainClose := plain(func(s *wiredin.H2Stack) { s.GoAway.Drain = wiredin.DrainClose })
	goAway := func(last uint32) step {
		return recv(inGoAway{lastID: last, code: wire.ErrCodeNo, debug: "bye"})
	}
	runScripts(t, []script{
		{
			name:  "streams above the last stream id fail as unprocessed, the rest go on",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(get("/a")), openReq(get("/b")), openReq(get("/c")),
				goAway(3), expectAdmission(), openReq(get("/d")), recv(head(3, "200", true)),
			},
			want: []string{
				_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS",
				"HEADERS 5 END_STREAM END_HEADERS",
			},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "open 5", "failed 5 goaway last=3 NO_ERROR",
				"accepting=false max=4294967295", "open: goaway last=3 NO_ERROR",
				"head 3 200 [] end", "closed 3",
			},
		},
		{
			name:  "DrainClose ends the connection when the last stream ends",
			stack: drainClose,
			give: []step{
				recv(settings()), openReq(get("/")), goAway(1), recv(head(1, "200", true)),
			},
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 [] end", "closed 1",
				"ended goaway last=1 NO_ERROR",
			},
		},
		{
			name:       "DrainClose with no stream open ends at once",
			stack:      drainClose,
			give:       []step{recv(settings()), goAway(0)},
			want:       []string{_preface, _ack},
			wantEvents: []string{"credit 0", "ended goaway last=0 NO_ERROR"},
		},
		{
			name:  "DrainUntilIdle waits out the idle timeout",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(get("/")), goAway(1), wait(5 * time.Second),
				recv(head(1, "200", true)), expectDeadline(), wait(59 * time.Second),
				tickNow(), wait(time.Second), tickNow(),
			},
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "head 1 200 [] end", "closed 1", "deadline 1m5s",
				"ended idle",
			},
		},
		{
			name: "after the server's GOAWAY no GOAWAY of ours goes out, on close or error",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{
					OnError: wiredin.ErrorGoAwayAndResets, OnClose: wiredin.CloseGoAway,
				}
			}),
			give: []step{
				recv(settings()), openReq(get("/")), goAway(1),
				recv(inConnError{cause: wiredin.CauseMalformedFrame, code: wire.ErrCodeProtocol}),
			},
			want: []string{_preface, _ack, _getSent, "RST_STREAM 1 PROTOCOL_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 conn-error PROTOCOL_ERROR",
				"ended conn-error PROTOCOL_ERROR",
			},
		},
		{
			name: "DrainClose with CloseGoAway ends quietly after the server's GOAWAY",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{
					Drain: wiredin.DrainClose, OnClose: wiredin.CloseGoAway,
				}
			}),
			give:       []step{recv(settings()), goAway(0)},
			want:       []string{_preface, _ack},
			wantEvents: []string{"credit 0", "ended goaway last=0 NO_ERROR"},
		},
		{
			name: "DrainClose with CloseGoAwayAlways writes GOAWAY after the server's",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{
					Drain: wiredin.DrainClose, OnClose: wiredin.CloseGoAwayAlways,
				}
			}),
			give:       []step{recv(settings()), goAway(0)},
			want:       []string{_preface, _ack, "GOAWAY 0 NO_ERROR"},
			wantEvents: []string{"credit 0", "ended goaway last=0 NO_ERROR"},
		},
		{
			name:  "a stream waiting for a slot fails as unprocessed",
			stack: plain(),
			give: []step{
				recv(settings(_maxStreams, 1)), openReq(get("/a")), openReq(get("/b")),
				goAway(1),
			},
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "failed 3 goaway last=1 NO_ERROR",
			},
		},
	})
}

func TestConnError(t *testing.T) {
	okhttp := plain(func(s *wiredin.H2Stack) {
		s.GoAway.OnError = wiredin.ErrorGoAwayAndResets
	})
	twoOpen := []step{recv(settings()), openReq(get("/a")), openReq(get("/b"))}
	tooLarge := recv(inConnError{
		cause: wiredin.CauseFrameTooLarge, code: wire.ErrCodeFrameSize, reason: "frame too large",
	})
	badSettings := recv(inConnError{cause: wiredin.CauseFrameSize, code: wire.ErrCodeFrameSize})
	rules := []wiredin.ErrorRule{
		{Cause: wiredin.CauseFrameSize, Code: wire.ErrCodeProtocol, Debug: "bad length"},
		{Cause: wiredin.CauseFrameTooLarge, Debug: "too large"},
	}
	runScripts(t, []script{
		{
			name:  "ErrorGoAwayAndResets writes GOAWAY, then RST_STREAM per open stream",
			stack: okhttp,
			give:  append(twoOpen, tooLarge),
			want: []string{
				_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS",
				"GOAWAY 0 PROTOCOL_ERROR", "RST_STREAM 1 PROTOCOL_ERROR",
				"RST_STREAM 3 PROTOCOL_ERROR",
			},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "failed 1 conn-error FRAME_SIZE_ERROR",
				"failed 3 conn-error FRAME_SIZE_ERROR", "ended conn-error FRAME_SIZE_ERROR",
			},
		},
		{
			name: "ErrorGoAway writes GOAWAY with the error's code",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAway
			}),
			give: append(twoOpen, tooLarge),
			want: []string{
				_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS",
				"GOAWAY 0 FRAME_SIZE_ERROR",
			},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "failed 1 conn-error FRAME_SIZE_ERROR",
				"failed 3 conn-error FRAME_SIZE_ERROR", "ended conn-error FRAME_SIZE_ERROR",
			},
		},
		{
			name: "an ErrorRule sets the GOAWAY's code and debug data for its cause",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAway
				s.GoAway.Rules = rules
			}),
			give: append(twoOpen, badSettings),
			want: []string{
				_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS",
				`GOAWAY 0 PROTOCOL_ERROR debug="bad length"`,
			},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "failed 1 conn-error FRAME_SIZE_ERROR",
				"failed 3 conn-error FRAME_SIZE_ERROR", "ended conn-error FRAME_SIZE_ERROR",
			},
		},
		{
			name: "an ErrorRule without a code keeps the rule's",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAway
				s.GoAway.Rules = rules
			}),
			give: append(twoOpen, tooLarge),
			want: []string{
				_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS",
				`GOAWAY 0 FRAME_SIZE_ERROR debug="too large"`,
			},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "failed 1 conn-error FRAME_SIZE_ERROR",
				"failed 3 conn-error FRAME_SIZE_ERROR", "ended conn-error FRAME_SIZE_ERROR",
			},
		},
		{
			name: "a cause with no ErrorRule writes the rule's code and no debug data",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAway
				s.GoAway.Rules = rules[:1]
			}),
			give:       []step{recv(inPing{})},
			want:       []string{_preface, "GOAWAY 0 PROTOCOL_ERROR"},
			wantEvents: []string{"ended conn-error PROTOCOL_ERROR"},
		},
		{
			name: "an ErrorRule changes ErrorGoAwayAndResets' GOAWAY, not its resets",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAwayAndResets
				s.GoAway.Rules = []wiredin.ErrorRule{
					{Cause: wiredin.CauseFrameTooLarge, Code: wire.ErrCodeFrameSize, Debug: "x"},
				}
			}),
			give: append(twoOpen[:2:2], tooLarge),
			want: []string{
				_preface, _ack, _getSent,
				`GOAWAY 0 FRAME_SIZE_ERROR debug="x"`, "RST_STREAM 1 PROTOCOL_ERROR",
			},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 conn-error FRAME_SIZE_ERROR",
				"ended conn-error FRAME_SIZE_ERROR",
			},
		},
		{
			name:  "ErrorClose writes nothing",
			stack: plain(),
			give:  append(twoOpen, tooLarge),
			want:  []string{_preface, _ack, _getSent, "HEADERS 3 END_STREAM END_HEADERS"},
			wantEvents: []string{
				"credit 0", "open 1", "open 3", "failed 1 conn-error FRAME_SIZE_ERROR",
				"failed 3 conn-error FRAME_SIZE_ERROR", "ended conn-error FRAME_SIZE_ERROR",
			},
		},
		{
			name:       "a first frame other than SETTINGS is a connection error",
			stack:      okhttp,
			give:       []step{recv(inPing{})},
			want:       []string{_preface, "GOAWAY 0 PROTOCOL_ERROR"},
			wantEvents: []string{"ended conn-error PROTOCOL_ERROR"},
		},
		{
			name:  "an ended connection takes no more input",
			stack: plain(),
			give: []step{
				recv(inPing{}), openReq(get("/")), recv(settings()), consume(1, 10),
				tickNow(), closeConn(), sendData(1, 1, true),
			},
			want: []string{_preface},
			wantEvents: []string{
				"ended conn-error PROTOCOL_ERROR", "open: conn-error PROTOCOL_ERROR",
				"send 1: conn-error PROTOCOL_ERROR",
			},
		},
		{
			name:  "abort fails the streams and writes nothing",
			stack: okhttp,
			give: []step{
				recv(settings()), openReq(get("/")), abortConn(io.ErrUnexpectedEOF),
			},
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 unexpected EOF", "ended unexpected EOF",
			},
		},
	})
}

func TestIdleAndClose(t *testing.T) {
	goAwayOnClose := plain(func(s *wiredin.H2Stack) { s.GoAway.OnClose = wiredin.CloseGoAway })
	runScripts(t, []script{
		{
			name:  "an idle connection ends at the idle timeout, with CloseGoAway's GOAWAY",
			stack: goAwayOnClose,
			give: []step{
				recv(settings()), expectDeadline(), wait(59 * time.Second), tickNow(),
				wait(time.Second), tickNow(),
			},
			want:       []string{_preface, _ack, "GOAWAY 0 NO_ERROR"},
			wantEvents: []string{"credit 0", "deadline 1m0s", "ended idle"},
		},
		{
			name: "CloseDebug goes with CloseGoAwayAlways's GOAWAY",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnClose = wiredin.CloseGoAwayAlways
				s.GoAway.CloseDebug = "shutdown\x00"
			}),
			give:       []step{recv(settings()), closeConn()},
			want:       []string{_preface, _ack, `GOAWAY 0 NO_ERROR debug="shutdown\x00"`},
			wantEvents: []string{"credit 0", "ended closed"},
		},
		{
			name: "CloseDebug goes with CloseGoAway's too",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnClose, s.GoAway.CloseDebug = wiredin.CloseGoAway, "bye"
			}),
			give:       []step{recv(settings()), closeConn()},
			want:       []string{_preface, _ack, `GOAWAY 0 NO_ERROR debug="bye"`},
			wantEvents: []string{"credit 0", "ended closed"},
		},
		{
			name:       "CloseQuiet writes nothing",
			stack:      plain(),
			give:       []step{recv(settings()), wait(time.Minute), tickNow()},
			want:       []string{_preface, _ack},
			wantEvents: []string{"credit 0", "ended idle"},
		},
		{
			name:  "an open stream holds the deadline off, and its end restarts it",
			stack: plain(),
			give: []step{
				recv(settings()), wait(10 * time.Second), openReq(get("/")), expectDeadline(),
				wait(time.Hour), tickNow(), recv(head(1, "200", true)), expectDeadline(),
			},
			want: []string{_preface, _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "deadline none", "head 1 200 [] end", "closed 1",
				"deadline 1h1m10s",
			},
		},
		{
			name:  "close fails open streams",
			stack: goAwayOnClose,
			give:  []step{recv(settings()), openReq(get("/")), closeConn(), expectDeadline()},
			want:  []string{_preface, _ack, _getSent, "GOAWAY 0 NO_ERROR"},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 closed", "ended closed", "deadline none",
			},
		},
	})
}

func TestIdlePing(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) { s.Idle = &wiredin.H2Idle{Ping: 20 * time.Second} })
	runScripts(t, []script{
		{
			name:  "a PING once nothing was read for Ping, again after the next frame",
			stack: stack,
			give: []step{
				recv(settings()), expectDeadline(), wait(20 * time.Second), tickNow(),
				expectDeadline(), wait(time.Second), recv(inPing{ack: true}), expectDeadline(),
				wait(20 * time.Second), tickNow(), wait(19 * time.Second), tickNow(),
			},
			want: []string{
				_preface, _ack, "PING 0000000000000000", "PING 0000000000000000",
			},
			wantEvents: []string{
				"credit 0", "deadline 20s", "deadline 1m0s", "deadline 41s", "ended idle",
			},
		},
		{
			name:  "frames from the server put it off",
			stack: stack,
			give: []step{
				recv(settings()), wait(15 * time.Second), recv(inWindowUpdate{increment: 1}),
				expectDeadline(), wait(5 * time.Second), tickNow(),
			},
			want:       []string{_preface, _ack},
			wantEvents: []string{"credit 0", "credit 0", "deadline 35s"},
		},
		{
			name:       "none before the server's SETTINGS",
			stack:      stack,
			give:       []step{expectDeadline()},
			want:       []string{_preface},
			wantEvents: []string{"deadline 1m0s"},
		},
	})
}

func TestIdlePingTimeout(t *testing.T) {
	stack := func(onError wiredin.ErrorAction) wiredin.H2Stack {
		return plain(func(s *wiredin.H2Stack) {
			s.Idle = &wiredin.H2Idle{Ping: 20 * time.Second, PingTimeout: 8 * time.Second}
			s.GoAway.OnError = onError
		})
	}
	const ping = "PING 0000000000000000"
	// silent leaves the PING of the 20th second unanswered until just before it times out.
	silent := []step{
		recv(settings()), openReq(get("/")), wait(20 * time.Second), tickNow(),
		expectDeadline(), wait(8*time.Second - 1), tickNow(), mark("timeout"),
	}
	runScripts(t, []script{
		{
			name:  "an unanswered PING ends the connection and its streams",
			stack: stack(wiredin.ErrorGoAway),
			give:  append(slices.Clone(silent), wait(1), tickNow(), expectDeadline()),
			want: []string{
				_preface, _ack, _getSent, ping, "-- timeout", "GOAWAY 0 INTERNAL_ERROR",
			},
			wantEvents: []string{
				"credit 0", "open 1", "deadline 28s", "failed 1 h2: PING timed out",
				"ended h2: PING timed out", "deadline none",
			},
		},
		{
			name:  "ErrorClose writes nothing",
			stack: stack(wiredin.ErrorClose),
			give:  append(slices.Clone(silent), wait(1), tickNow()),
			want:  []string{_preface, _ack, _getSent, ping, "-- timeout"},
			wantEvents: []string{
				"credit 0", "open 1", "deadline 28s", "failed 1 h2: PING timed out",
				"ended h2: PING timed out",
			},
		},
		{
			name:  "any frame answers it",
			stack: stack(wiredin.ErrorGoAway),
			give: append(slices.Clone(silent),
				recv(inWindowUpdate{increment: 1}), wait(1), tickNow(), expectDeadline()),
			want:       []string{_preface, _ack, _getSent, ping, "-- timeout"},
			wantEvents: []string{"credit 0", "open 1", "deadline 28s", "credit 0", "deadline 47.999999999s"},
		},
	})
}

func TestNoIdleTimeout(t *testing.T) {
	m := newMachine(plain(), 0, _t0)
	m.onFrame(_t0, settings())
	if _, err := m.open(_t0, get("/")); err != nil {
		t.Fatal(err)
	}
	m.onFrame(_t0, head(1, "200", true))
	later := _t0.Add(24 * time.Hour)
	if d := m.deadline(); !d.IsZero() {
		t.Errorf("deadline() = %v, want none", d)
	}
	m.tick(later)
	if err := m.ended(); err != nil {
		t.Fatalf("ended() = %v after a tick a day on, want nil", err)
	}
	if !m.accepting() {
		t.Error("accepting() = false, want true")
	}
}

func TestPush(t *testing.T) {
	runScripts(t, []script{
		{
			name: "PUSH_PROMISE after ENABLE_PUSH=0 is a connection error",
			stack: plain(func(s *wiredin.H2Stack) {
				s.Settings = []wiredin.H2Setting{{ID: wiredin.SettingEnablePush, Value: 0}}
			}),
			give: []step{
				recv(settings()), openReq(get("/")), recv(inPushPromise{promised: 2}),
			},
			want: []string{"PREFACE; SETTINGS ENABLE_PUSH=0", _ack, _getSent},
			wantEvents: []string{
				"credit 0", "open 1", "failed 1 conn-error PROTOCOL_ERROR",
				"ended conn-error PROTOCOL_ERROR",
			},
		},
		{
			name:  "a promise is cancelled when push is on",
			stack: plain(),
			give: []step{
				recv(settings()), openReq(get("/")), recv(inPushPromise{promised: 2}),
			},
			want:       []string{_preface, _ack, _getSent, "RST_STREAM 2 CANCEL"},
			wantEvents: []string{"credit 0", "open 1"},
		},
	})
}
