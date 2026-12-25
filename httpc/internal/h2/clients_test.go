package h2

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// TestStartSoon checks that a first request waits for the server's SETTINGS, but not past
// the grace, as Chrome's does.
func TestStartSoon(t *testing.T) {
	soon := plain(func(s *wiredin.H2Stack) { s.Start = wiredin.StartSoon })
	tests := []script{
		{
			name:       "settings come first",
			stack:      soon,
			give:       []step{openReq(get("/")), recv(settings())},
			want:       []string{"PREFACE; SETTINGS", "SETTINGS ACK; HEADERS"},
			wantEvents: []string{"open 1", "credit 0", "credit 1"},
		},
		{
			name:  "settings stay out",
			stack: soon,
			give: []step{
				openReq(get("/")), expectDeadline(), wait(_startGrace), tickNow(),
				openReq(get("/")),
			},
			want: []string{
				"PREFACE; SETTINGS", "HEADERS", "HEADERS",
			},
			wantEvents: []string{"open 1", "deadline 1ms", "credit 1", "open 3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, tt.stack)
			h.run(tt.give...)
			assertLines(t, "frames", frameNames(h.writes), frameNames(tt.want))
			assertLines(t, "events", h.events, tt.wantEvents)
		})
	}
}

// frameNames keeps each frame's type of writes, for tests of what goes out when.
func frameNames(writes []string) []string {
	var out []string
	for _, w := range writes {
		for f := range strings.SplitSeq(w, "; ") {
			name, _, _ := strings.Cut(f, " ")
			if strings.HasPrefix(f, "SETTINGS ACK") {
				name = "ACK"
			}
			out = append(out, name)
		}
	}
	return out
}

// TestRequestPing checks the PING Chrome sends after the HEADERS of a request on a
// connection that read nothing for 10 s, and the GOAWAY once it stays unanswered.
func TestRequestPing(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.Idle = &wiredin.H2Idle{
			NoTimeout: true, RequestPing: 10 * time.Second, PingTimeout: 10 * time.Second,
		}
		s.GoAway = wiredin.GoAwayPolicy{
			OnError: wiredin.ErrorGoAway,
			Rules: []wiredin.ErrorRule{{
				Cause: wiredin.CausePingTimeout, Code: wiredin.H2ProtocolError,
				Debug: "Failed ping.",
			}},
		}
	})
	opened := func(quiet time.Duration, more ...step) []string {
		h := newHarness(t, stack)
		h.run(openReq(get("/")), recv(settings()), recv(head(1, "200", true)))
		n := len(h.writes)
		h.run(append([]step{wait(quiet), openReq(get("/"))}, more...)...)
		return h.writes[n:]
	}
	if got := opened(8 * time.Second); len(got) != 1 {
		t.Errorf("after 8 s: writes %q, want the HEADERS alone", got)
	}
	got := opened(12*time.Second, openReq(get("/")), wait(10*time.Second), tickNow())
	if len(got) != 4 || got[1] != "PING 0000000000000001" ||
		!strings.HasPrefix(got[0], "HEADERS 3") || !strings.HasPrefix(got[2], "HEADERS 5") ||
		got[3] != `GOAWAY 0 PROTOCOL_ERROR debug="Failed ping."` {
		t.Errorf("after 12 s: writes %q, want HEADERS, one PING, HEADERS and a GOAWAY", got)
	}
}

func TestSplitCookies(t *testing.T) {
	h := newHarness(t, plain(func(s *wiredin.H2Stack) { s.SplitCookies = true }))
	req := get("/")
	req.Header = fields("cookie", "a=1; b=2; c=3", "x", "y; z")
	h.run(openReq(req))
	if want := "cookie=a=1 cookie=b=2 cookie=c=3 x=y; z"; len(h.blocks) != 1 ||
		!strings.Contains(h.blocks[0], want) {
		t.Errorf("block %q, want one holding %q", h.blocks, want)
	}
}

// TestConnEmptyBody checks where a POST with an empty body ends its stream.
func TestConnEmptyBody(t *testing.T) {
	tests := []struct {
		name      string
		inHeaders bool
		want      []string
	}{
		{name: "in headers", inHeaders: true, want: []string{"HEADERS 1 END_STREAM"}},
		{name: "in data", want: []string{"HEADERS 1", "DATA 1 0 END_STREAM"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
				s.EmptyBodyInHeaders = tt.inHeaders
			}), time.Minute)
			tc.s.handshake()
			rt := tc.start(context.Background(), postReq(bodyOf(""), 0))
			tc.s.expect(tt.want...)
			tc.s.headers(1, true, ":status", "200")
			if r := await(t, rt); r.err != nil {
				t.Fatal(r.err)
			}
		})
	}
}

func expecting(e wiredin.ExpectPolicy) *wire.Request {
	req := postReq(bodyOf("data"), 4)
	req.Header = fields("expect", "100-continue")
	req.Expect = &e
	return req
}

// TestConnExpect checks when a request with Expect: 100-continue sends its body.
func TestConnExpect(t *testing.T) {
	const body = "DATA 1 4 END_STREAM"
	tests := []struct {
		name   string
		policy wiredin.ExpectPolicy
		status string // the server's answer to the HEADERS, if any
		want   string // the frame that answer or the timeout brings
	}{
		{name: "continue", policy: wiredin.ExpectPolicy{}, status: "100", want: body},
		{name: "timeout", policy: wiredin.ExpectPolicy{Timeout: 20 * time.Millisecond},
			want: body},
		{name: "success sends the body", status: "200", want: body,
			policy: wiredin.ExpectPolicy{Timeout: time.Minute, BodyOnSuccess: true}},
		{name: "failure drops the body", status: "403", want: "DATA 1 0 END_STREAM",
			policy: wiredin.ExpectPolicy{Timeout: time.Minute, BodyOnSuccess: true}},
		{name: "success drops the body", status: "200", want: "DATA 1 0 END_STREAM",
			policy: wiredin.ExpectPolicy{Timeout: time.Minute}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
				s.Writes.HeadersWithBody = true
			}), time.Minute)
			tc.s.handshake()
			rt := tc.start(context.Background(), expecting(tt.policy))
			tc.s.expect("HEADERS 1")
			if tt.status != "" {
				tc.s.headers(1, false, ":status", tt.status)
			}
			tc.s.expect(tt.want)
			if tt.status == "" || tt.status == "100" {
				tc.s.headers(1, true, ":status", "200")
			} else {
				tc.s.check(tc.s.fr.WriteData(1, true, nil))
			}
			r := await(t, rt)
			if r.err != nil {
				t.Fatal(r.err)
			}
			readAll(t, r.resp.Body)
		})
	}
}

// TestConnExpectCancel checks that a request still waiting for its 100 (Continue) is reset
// when its context ends, as OkHttp's is after its read timeout.
func TestConnExpectCancel(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := tc.start(ctx, expecting(wiredin.ExpectPolicy{}))
	tc.s.expect("HEADERS 1")
	cancel()
	tc.s.expect("RST_STREAM 1 CANCEL")
	if r := await(t, rt); !errors.Is(r.err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", r.err)
	}
}

// TestConnBodyFirst checks that HEADERS wait for a slow body's first octets under BodyFirst,
// as curl's do, and leave no trace of a request cancelled before them.
func TestConnBodyFirst(t *testing.T) {
	tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
		s.Writes.HeadersWithBody, s.Writes.BodyFirst = true, true
	}), time.Minute)
	tc.s.handshake()

	ctx, cancel := context.WithCancel(context.Background())
	dead, dw := pipeBody()
	rt := tc.start(ctx, postReq(dead, 4))
	cancel()
	if r := await(t, rt); !errors.Is(r.err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", r.err)
	}
	dw.Close()

	body, pw := pipeBody()
	rt = tc.start(context.Background(), postReq(body, 4))
	time.Sleep(5 * _bodyGrace)
	tc.s.sync() // nothing but the PING's ACK is out
	if _, err := pw.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	tc.s.expect("HEADERS 1", "DATA 1 4 END_STREAM")
	tc.s.headers(1, true, ":status", "200")
	if r := await(t, rt); r.err != nil {
		t.Fatal(r.err)
	}
}

// TestConnFilledBodyEnd checks how a DataFilled body whose length is a multiple of a full
// frame ends.
func TestConnFilledBodyEnd(t *testing.T) {
	tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
		s.Writes.HeadersWithBody, s.Writes.Data = true, wiredin.DataFilled
	}), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(),
		postReq(bodyOf(strings.Repeat("x", _bodyChunk)), _bodyChunk))
	tc.s.expect("HEADERS 1", "DATA 1 16384", "DATA 1 0 END_STREAM")
	tc.s.headers(1, true, ":status", "200")
	if r := await(t, rt); r.err != nil {
		t.Fatal(r.err)
	}
}

// TestConnErrorLinger checks that the socket stays open after our GOAWAY until the server
// closes it or the client is closed.
func TestConnErrorLinger(t *testing.T) {
	tests := []struct {
		name string
		end  func(*testConn)
	}{
		{name: "server closes", end: func(tc *testConn) { tc.s.nc.Close() }},
		{name: "client closes", end: func(tc *testConn) { tc.Close() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: true}
			}), time.Minute)
			tc.s.handshake()
			tc.s.check(tc.s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5)))
			if f := tc.s.next(); f.typ != http2.FrameGoAway {
				t.Fatalf("frame %v, want a GOAWAY", f)
			}
			select {
			case f := <-tc.s.got:
				t.Fatalf("got %v while lingering, want an open socket", f)
			case <-time.After(50 * time.Millisecond):
			}
			tt.end(tc)
			await(t, tc.gone)
		})
	}
}

// TestConnErrorLingerStream checks that a frame at fault on an open stream closes the socket at
// once, and one on another stream does not.
func TestConnErrorLingerStream(t *testing.T) {
	tests := []struct {
		name string
		typ  http2.FrameType
		on   uint32
		want bool // closed at once
	}{
		{name: "settings on the open stream", typ: http2.FrameSettings, on: 1, want: true},
		{name: "ping on the open stream", typ: http2.FramePing, on: 1, want: true},
		{name: "settings on no stream of ours", typ: http2.FrameSettings, on: 7},
		{name: "ping on no stream of ours", typ: http2.FramePing, on: 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: true}
			}), time.Minute)
			tc.s.handshake()
			rt := tc.start(context.Background(), get("/"))
			tc.s.expect("HEADERS 1 END_STREAM")
			payload := make([]byte, 8)
			if tt.typ == http2.FrameSettings {
				payload = nil
			}
			tc.s.check(tc.s.fr.WriteRawFrame(tt.typ, 0, tt.on, payload))
			tc.s.expect("GOAWAY PROTOCOL_ERROR")
			if r := await(t, rt); r.err == nil {
				t.Error("the request got a response, want the connection's error")
			}
			closed := false
			select {
			case <-tc.gone:
				closed = true
			case <-time.After(50 * time.Millisecond):
			}
			if closed != tt.want {
				t.Errorf("closed at once = %v, want %v", closed, tt.want)
			}
		})
	}
}

// TestSmallWindowUpdate checks that SmallAfter returns a few octets once the last update of
// their window is old, for the connection and a stream still receiving.
func TestSmallWindowUpdate(t *testing.T) {
	h := newHarness(t, plain(func(s *wiredin.H2Stack) { s.Flow.SmallAfter = 5 * time.Second }))
	h.run(openReq(get("/")), recv(settings()), recv(head(1, "200", false)))
	n := len(h.writes)
	h.run(recv(data(1, 7, false)), consume(1, 7), wait(5*time.Second),
		recv(data(1, 3, false)), consume(1, 3), recv(data(1, 2, true)), consume(1, 2))
	want := []string{"WINDOW_UPDATE 0 +10; WINDOW_UPDATE 1 +10"}
	assertLines(t, "writes", h.writes[n:], want)
}

// lingerConn is a pipe that logs the linger its owner sets.
type lingerConn struct {
	net.Conn
	set chan int
}

func (c *lingerConn) SetLinger(sec int) error {
	c.set <- sec
	return nil
}

// TestConnErrorLingerReset checks that octets the server sends after our GOAWAY end the wait and
// reset the connection, and that its close alone does not.
func TestConnErrorLingerReset(t *testing.T) {
	tests := []struct {
		name     string
		settings []byte // at fault, as the reader or the machine finds
		goAway   string
		more     bool
	}{
		{name: "cut frame, more", settings: make([]byte, 5), goAway: "FRAME_SIZE_ERROR", more: true},
		{name: "cut frame, close", settings: make([]byte, 5), goAway: "FRAME_SIZE_ERROR"},
		{name: "bad value, more", settings: []byte{0, 2, 0, 0, 0, 1}, goAway: "PROTOCOL_ERROR", more: true},
		{name: "bad value, close", settings: []byte{0, 2, 0, 0, 0, 1}, goAway: "PROTOCOL_ERROR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stack := plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: true}
			})
			lc := &lingerConn{set: make(chan int, 1)}
			tc := newTestConnOver(t, stack, time.Minute, func(nc net.Conn) net.Conn {
				lc.Conn = nc
				return lc
			})
			tc.s.handshake()
			tc.s.check(tc.s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, tt.settings))
			tc.s.expect("GOAWAY " + tt.goAway)
			time.Sleep(20 * time.Millisecond) // past the end, as on the lab's port 8483
			if tt.more {
				_ = tc.s.fr.WritePing(false, [8]byte{}) // the close may cut it short
			} else {
				tc.s.nc.Close()
			}
			await(t, tc.gone)
			if got := len(lc.set) == 1; got != tt.more {
				t.Errorf("connection reset = %v, want %v", got, tt.more)
			}
		})
	}
}
