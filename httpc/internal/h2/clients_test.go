package h2

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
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

// TestH1RequiredPing checks the PINGs Safari sends on a connection whose stream was reset with
// HTTP_1_1_REQUIRED, and that they keep it open past its idle timeout (ports 8471, 8488, 8490).
func TestH1RequiredPing(t *testing.T) {
	const idle = 240 * time.Second
	refuse := func(id uint32) step {
		return recv(inRSTStream{id: id, code: wire.ErrCodeHTTP11Required})
	}
	ack := recv(inPing{ack: true})
	pings := func(h *harness) (n int) {
		for _, w := range h.writes {
			if strings.HasPrefix(w, "PING") {
				n++
			}
		}
		return n
	}
	tests := []struct {
		name  string
		start []step
		every time.Duration
		acked bool
		want  int // after 100 intervals
	}{
		{
			name:  "its only request",
			start: []step{openReq(get("/")), recv(settings()), refuse(1)},
			every: 2 * time.Second, acked: true, want: 100,
		},
		{
			name: "after a response",
			start: []step{
				openReq(get("/")), recv(settings()), recv(head(1, "200", true)),
				openReq(get("/")), refuse(3),
			},
			every: 45 * time.Second, acked: true, want: 100,
		},
		{
			name:  "unanswered",
			start: []step{openReq(get("/")), recv(settings()), refuse(1)},
			every: 2 * time.Second, want: 6,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, labStack(t, "safari"))
			h.m.idleTimeout = idle
			h.run(tt.start...)
			h.run(wait(tt.every-time.Millisecond), tickNow())
			if n := pings(h); n != 0 {
				t.Errorf("%d PINGs before the first interval passed", n)
			}
			h.run(wait(time.Millisecond), tickNow())
			for range 99 {
				if tt.acked {
					h.run(ack)
				}
				h.run(wait(tt.every), tickNow())
			}
			if n := pings(h); n != tt.want {
				t.Errorf("%d PINGs, want %d", n, tt.want)
			}
			if !slices.Contains(h.writes, "PING 0100000000000000") {
				t.Errorf("writes %q, want the second PING to carry 1 in little-endian", h.writes)
			}
			if err := h.m.ended(); err != nil {
				t.Errorf("connection ended: %v", err)
			}
		})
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

// TestPriorityChain checks that Chrome's streams depend on the newest one still open, as on the
// lab's port 8489.
func TestPriorityChain(t *testing.T) {
	h := newHarness(t, labStack(t, "chrome-nav")) // which waits for no SETTINGS
	h.run(
		openReq(get("/a")), recv(settings()), openReq(get("/b")), openReq(get("/c")),
		recv(head(5, "200", true)), openReq(get("/d")),
		recv(head(1, "200", true)), recv(head(3, "200", true)), recv(head(7, "200", true)),
		openReq(get("/e")),
	)
	var got []string
	for _, w := range h.writes {
		for f := range strings.SplitSeq(w, "; ") {
			if strings.HasPrefix(f, "HEADERS") {
				_, dep, _ := strings.Cut(f, "dep=")
				dep, _, _ = strings.Cut(dep, " ")
				got = append(got, dep)
			}
		}
	}
	if want := []string{"0", "1", "3", "3", "0"}; !slices.Equal(got, want) {
		t.Errorf("dependencies %q, want %q", got, want)
	}
}

// TestBodyHeaders checks which requests the second template orders: those with a content-length.
func TestBodyHeaders(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) {
		s.Headers = wiredin.HeaderTemplate{{Name: "a", Value: "get", Kind: wiredin.FieldDefault}}
		s.BodyHeaders = wiredin.HeaderTemplate{
			{Name: "content-length", Kind: wiredin.FieldComputed},
			{Name: "a", Value: "body", Kind: wiredin.FieldDefault},
		}
	})
	empty := get("/")
	empty.Method = "POST"
	tests := []struct {
		name string
		give *wire.Request
		want string
	}{
		{name: "get", give: get("/"), want: "a=get"},
		{name: "post", give: post(10), want: "content-length=10 a=body"},
		{name: "post without a body", give: empty, want: "content-length=0 a=body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, stack)
			h.run(openReq(tt.give))
			if len(h.blocks) != 1 || !strings.HasSuffix(h.blocks[0], tt.want) {
				t.Errorf("block %q, want one ending in %q", h.blocks, tt.want)
			}
		})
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
				s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: time.Minute}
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

func closedAtOnce(tc *testConn) bool {
	select {
	case <-tc.gone:
		return true
	case <-time.After(50 * time.Millisecond):
		return false
	}
}

// TestConnErrorLingerRequest checks when a request on a connection that lingers fails: with the
// connection, or once its context ends or it sends body, and at once when the same read brought
// a request news before the frame at fault.
func TestConnErrorLingerRequest(t *testing.T) {
	bad := func(s *fakeServer) {
		s.check(s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5)))
	}
	head := func(s *fakeServer) { s.headers(1, false, ":status", "200") }
	stack := plain(func(s *wiredin.H2Stack) {
		s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: time.Minute}
	})
	open := func(ctx context.Context, t *testing.T, req *wire.Request) (*testConn, chan rtResult) {
		tc := newTestConn(t, stack, time.Minute)
		tc.s.handshake()
		rt := tc.start(ctx, req)
		tc.s.until(http2.FrameHeaders)
		return tc, rt
	}
	isConnError := func(t *testing.T, err error) {
		t.Helper()
		if _, ok := errors.AsType[*wire.ConnError](err); !ok {
			t.Errorf("err = %v, want the connection's error", err)
		}
	}

	t.Run("server closes", func(t *testing.T) {
		tc, rt := open(context.Background(), t, get("/"))
		bad(tc.s)
		tc.s.until(http2.FrameGoAway)
		select {
		case r := <-rt:
			t.Fatalf("the request ended with %v before the server closed", r.err)
		case <-time.After(50 * time.Millisecond):
		}
		tc.s.nc.Close()
		isConnError(t, await(t, rt).err)
	})
	t.Run("the wait ends", func(t *testing.T) {
		tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
			s.GoAway = wiredin.GoAwayPolicy{
				OnError: wiredin.ErrorGoAway, ErrorLinger: 100 * time.Millisecond,
			}
		}), time.Minute)
		tc.s.handshake()
		rt := tc.start(context.Background(), get("/"))
		tc.s.until(http2.FrameHeaders)
		start := time.Now()
		bad(tc.s)
		tc.s.until(http2.FrameGoAway)
		isConnError(t, await(t, rt).err)
		if d := time.Since(start); d < 100*time.Millisecond {
			t.Errorf("the request failed after %v, want 100ms or more", d)
		}
		await(t, tc.gone)
	})
	t.Run("context ends", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		tc, rt := open(ctx, t, get("/"))
		bad(tc.s)
		tc.s.until(http2.FrameGoAway)
		cancel()
		if err := await(t, rt).err; !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if closedAtOnce(tc) {
			t.Error("the connection closed with the request")
		}
	})
	t.Run("request sends body", func(t *testing.T) {
		body, pw := pipeBody()
		tc, rt := open(context.Background(), t, postReq(body, 4))
		bad(tc.s)
		tc.s.until(http2.FrameGoAway)
		if _, err := pw.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
		isConnError(t, await(t, rt).err)
		await(t, tc.gone)
	})
	t.Run("head in the same read", func(t *testing.T) {
		tc, rt := open(context.Background(), t, get("/"))
		tc.s.together(func() { head(tc.s); bad(tc.s) })
		tc.s.until(http2.FrameGoAway)
		if r := await(t, rt); r.err != nil {
			t.Fatal(r.err)
		}
		await(t, tc.gone)
	})
	t.Run("head in an earlier read", func(t *testing.T) {
		tc, rt := open(context.Background(), t, get("/"))
		head(tc.s)
		r := await(t, rt)
		if r.err != nil {
			t.Fatal(r.err)
		}
		bad(tc.s)
		tc.s.until(http2.FrameGoAway)
		if closedAtOnce(tc) {
			t.Error("the connection closed at once")
		}
		tc.s.nc.Close()
		_, err := io.ReadAll(r.resp.Body)
		isConnError(t, err)
	})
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
				s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: time.Minute}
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
			if closed := closedAtOnce(tc); closed != tt.want {
				t.Errorf("closed at once = %v, want %v", closed, tt.want)
			}
			tc.s.nc.Close()
			if r := await(t, rt); r.err == nil {
				t.Error("the request got a response, want the connection's error")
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

// TestTooLargeResets checks that a frame above SETTINGS_MAX_FRAME_SIZE resets the connection
// under TooLargeResets alone, and that a server that stops halfway does not hold the close up.
func TestTooLargeResets(t *testing.T) {
	tests := []struct {
		name   string
		resets bool
		cut    bool
	}{
		{name: "resets", resets: true},
		{name: "reads it"},
		{name: "reads what there is", cut: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := &lingerConn{set: make(chan int, 1)}
			tc := newTestConnOver(t, plain(func(s *wiredin.H2Stack) {
				s.GoAway = wiredin.GoAwayPolicy{
					OnError: wiredin.ErrorGoAway, TooLargeResets: tt.resets,
				}
			}), time.Minute, func(nc net.Conn) net.Conn {
				lc.Conn = nc
				return lc
			})
			tc.s.handshake()
			frame := append([]byte{0, 0x40, 1, 0, 0, 0, 0, 0, 1}, make([]byte, 16385)...)
			if tt.cut {
				frame = frame[:100]
			}
			go func() { _, _ = tc.s.nc.Write(frame) }() // cut short by the reset
			tc.s.expect("GOAWAY FRAME_SIZE_ERROR")
			await(t, tc.gone)
			if got := len(lc.set) == 1; got != tt.resets {
				t.Errorf("connection reset = %v, want %v", got, tt.resets)
			}
		})
	}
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
				s.GoAway = wiredin.GoAwayPolicy{OnError: wiredin.ErrorGoAway, ErrorLinger: time.Minute}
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
