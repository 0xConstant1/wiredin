package h2

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const _testTimeout = 5 * time.Second

// sframe is one frame the server read, in memory of its own, or the end of the stream.
type sframe struct {
	typ    http2.FrameType
	id     uint32
	flags  http2.Flags
	fields []hpack.HeaderField
	data   []byte
	code   http2.ErrCode
	debug  string // a GOAWAY's
	incr   uint32
	err    error
}

func (f sframe) String() string {
	if f.err != nil {
		return "EOF"
	}
	end := ""
	if f.flags.Has(http2.FlagDataEndStream) &&
		(f.typ == http2.FrameData || f.typ == http2.FrameHeaders) {
		end = " END_STREAM"
	}
	switch f.typ {
	case http2.FrameHeaders:
		return fmt.Sprintf("HEADERS %d%s", f.id, end)
	case http2.FrameData:
		return fmt.Sprintf("DATA %d %d%s", f.id, len(f.data), end)
	case http2.FrameRSTStream:
		return fmt.Sprintf("RST_STREAM %d %v", f.id, f.code)
	case http2.FrameGoAway:
		return fmt.Sprintf("GOAWAY %v", f.code)
	case http2.FrameWindowUpdate:
		return fmt.Sprintf("WINDOW_UPDATE %d %d", f.id, f.incr)
	case http2.FrameSettings, http2.FramePing:
		if f.flags.Has(http2.FlagSettingsAck) {
			return f.typ.String() + " ACK"
		}
	}
	return f.typ.String()
}

// fakeServer is the server end of a net.Pipe. A goroutine reads the client's frames in
// order; the test goroutine takes them with next and writes the server's frames.
type fakeServer struct {
	t      *testing.T
	nc     net.Conn
	fr     *http2.Framer
	enc    *hpack.Encoder
	encBuf bytes.Buffer
	got    chan sframe
	stop   chan struct{}
	done   chan struct{}
}

type testConn struct {
	*Conn
	s    *fakeServer
	gone chan error // size 1: onGone's error
}

// together sends the frames write writes in one write.
func (s *fakeServer) together(write func()) {
	s.t.Helper()
	var buf bytes.Buffer
	fr := s.fr
	s.fr = http2.NewFramer(&buf, nil)
	write()
	s.fr = fr
	_, err := s.nc.Write(buf.Bytes())
	s.check(err)
}

// newTestConn starts a client Conn over a pipe to a fake server. Cleanups close both,
// then check that no goroutine leaked.
func newTestConn(t *testing.T, s wiredin.H2Stack, idle time.Duration) *testConn {
	t.Helper()
	return newTestConnOver(t, s, idle, func(nc net.Conn) net.Conn { return nc })
}

// newTestConnOver is newTestConn with the client's end of the pipe wrapped.
func newTestConnOver(
	t *testing.T, s wiredin.H2Stack, idle time.Duration, wrap func(net.Conn) net.Conn,
) *testConn {
	t.Helper()
	t.Cleanup(func() { goleak.VerifyNone(t) })
	if err := (wiredin.HTTPStack{H2: &s}).Validate(); err != nil {
		t.Fatal(err)
	}
	cnc, snc := net.Pipe()
	srv := &fakeServer{
		t:    t,
		nc:   snc,
		fr:   http2.NewFramer(snc, nil),
		got:  make(chan sframe),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	srv.enc = hpack.NewEncoder(&srv.encBuf)
	go srv.read()
	tc := &testConn{s: srv, gone: make(chan error, 1)}
	tc.Conn = New(wrap(cnc), s, idle, func(_ *Conn, err error) { tc.gone <- err })
	t.Cleanup(func() {
		tc.Close()
		close(srv.stop)
		snc.Close()
		<-srv.done
	})
	return tc
}

func (s *fakeServer) read() {
	defer close(s.done)
	send := func(f sframe) bool {
		select {
		case s.got <- f:
			return true
		case <-s.stop:
			return false
		}
	}
	preface := make([]byte, len(_clientPreface))
	if _, err := io.ReadFull(s.nc, preface); err != nil {
		send(sframe{err: err})
		return
	}
	fr := http2.NewFramer(nil, s.nc)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			send(sframe{err: err})
			return
		}
		h := f.Header()
		sf := sframe{typ: h.Type, id: h.StreamID, flags: h.Flags}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			sf.fields = f.Fields
		case *http2.DataFrame:
			sf.data = bytes.Clone(f.Data())
		case *http2.RSTStreamFrame:
			sf.code = f.ErrCode
		case *http2.GoAwayFrame:
			sf.code = f.ErrCode
			sf.debug = string(f.DebugData())
		case *http2.WindowUpdateFrame:
			sf.incr = f.Increment
		}
		if !send(sf) {
			return
		}
	}
}

func (s *fakeServer) next() sframe {
	s.t.Helper()
	select {
	case f := <-s.got:
		return f
	case <-time.After(_testTimeout):
		s.t.Fatal("no frame from the client")
		return sframe{}
	}
}

// expect reads the next frames and checks them against want.
func (s *fakeServer) expect(want ...string) []sframe {
	s.t.Helper()
	frames := make([]sframe, len(want))
	for i, w := range want {
		frames[i] = s.next()
		if got := frames[i].String(); got != w {
			s.t.Fatalf("frame %d = %s, want %s", i, got, w)
		}
	}
	return frames
}

// until reads the client's frames up to the next of type typ, and returns it.
func (s *fakeServer) until(typ http2.FrameType) sframe {
	s.t.Helper()
	for {
		if f := s.next(); f.err != nil || f.typ == typ {
			return f
		}
	}
}

// handshake reads the client's SETTINGS, writes the server's and waits for the ACK.
func (s *fakeServer) handshake(settings ...http2.Setting) {
	s.t.Helper()
	s.expect("SETTINGS")
	s.check(s.fr.WriteSettings(settings...))
	s.expect("SETTINGS ACK")
}

// sync makes a PING round trip, so that the client has taken in all the server wrote.
func (s *fakeServer) sync() {
	s.t.Helper()
	s.check(s.fr.WritePing(false, [8]byte{7}))
	s.expect("PING ACK")
}

func (s *fakeServer) headers(id uint32, end bool, kv ...string) {
	s.t.Helper()
	s.check(s.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: s.block(kv...),
		EndStream:     end,
		EndHeaders:    true,
	}))
}

func (s *fakeServer) block(kv ...string) []byte {
	s.encBuf.Reset()
	for i := 0; i+1 < len(kv); i += 2 {
		s.check(s.enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]}))
	}
	return bytes.Clone(s.encBuf.Bytes())
}

func (s *fakeServer) check(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

type rtResult struct {
	resp *wire.Response
	err  error
}

// start reserves a stream and runs RoundTrip on a goroutine that wait joins.
func (tc *testConn) start(ctx context.Context, req *wire.Request) chan rtResult {
	tc.s.t.Helper()
	if !tc.Reserve() {
		tc.s.t.Fatal("Reserve() = false")
	}
	ch := make(chan rtResult, 1)
	go func() {
		resp, err := tc.RoundTrip(ctx, req)
		ch <- rtResult{resp: resp, err: err}
	}()
	return ch
}

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(_testTimeout):
		t.Fatal("timed out")
		var zero T
		return zero
	}
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// chunks is a request body that returns at most one chunk per Read, and EOF with the last.
type chunks []string

func (c *chunks) Read(p []byte) (int, error) {
	if len(*c) == 0 {
		return 0, io.EOF
	}
	n := copy(p, (*c)[0])
	if n < len((*c)[0]) {
		(*c)[0] = (*c)[0][n:]
		return n, nil
	}
	*c = (*c)[1:]
	if len(*c) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func chunked(parts ...string) wire.BodyFunc {
	return func() (io.ReadCloser, error) {
		c := chunks(parts)
		return io.NopCloser(&c), nil
	}
}

func bodyOf(s string) wire.BodyFunc {
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
}

func postReq(body wire.BodyFunc, length int64) *wire.Request {
	req := post(length)
	req.Body = body
	return req
}

func pipeBody() (wire.BodyFunc, *io.PipeWriter) {
	pr, pw := io.Pipe()
	return func() (io.ReadCloser, error) { return pr, nil }, pw
}

func TestConnRoundTrip(t *testing.T) {
	alone := plain(func(s *wiredin.H2Stack) { s.EndStreamAlone = true })
	tests := []struct {
		name        string
		stack       wiredin.H2Stack
		give        *wire.Request
		trailer     bool
		want        []string // the client's frames after its SETTINGS ACK
		wantTrailer string   // "" when there is none
	}{
		{name: "get", stack: plain(), give: get("/"), want: []string{"HEADERS 1 END_STREAM"}},
		{
			name:        "get with trailer",
			stack:       plain(),
			give:        get("/"),
			trailer:     true,
			want:        []string{"HEADERS 1 END_STREAM"},
			wantTrailer: "[x-checksum=abc]",
		},
		{
			name:  "post known length",
			stack: plain(),
			give:  postReq(bodyOf("abcdef"), 6),
			want:  []string{"HEADERS 1", "DATA 1 6 END_STREAM"},
		},
		{
			name:  "post empty",
			stack: plain(),
			give:  postReq(bodyOf(""), 0),
			want:  []string{"HEADERS 1", "DATA 1 0 END_STREAM"},
		},
		{
			name:  "post unknown length ends on the last chunk",
			stack: plain(),
			give:  postReq(chunked("ab", "cd", "ef"), -1),
			want:  []string{"HEADERS 1", "DATA 1 2", "DATA 1 2", "DATA 1 2 END_STREAM"},
		},
		{
			name:  "post unknown length EndStreamAlone",
			stack: alone,
			give:  postReq(chunked("ab", "cd"), -1),
			want:  []string{"HEADERS 1", "DATA 1 2", "DATA 1 2", "DATA 1 0 END_STREAM"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, tt.stack, time.Minute)
			tc.s.handshake()
			rt := tc.start(context.Background(), tt.give)
			tc.s.expect(tt.want...)

			tc.s.headers(1, false, ":status", "200", "content-type", "text/plain")
			tc.s.check(tc.s.fr.WriteData(1, !tt.trailer, []byte("hello")))
			if tt.trailer {
				tc.s.headers(1, true, "x-checksum", "abc")
			}
			r := await(t, rt)
			if r.err != nil {
				t.Fatal(r.err)
			}
			if r.resp.StatusCode != 200 || r.resp.Proto != wire.ProtoH2 {
				t.Errorf("status %d proto %v", r.resp.StatusCode, r.resp.Proto)
			}
			if got := describeFields(r.resp.Header); got != "[content-type=text/plain]" {
				t.Errorf("header = %q", got)
			}
			if got := readAll(t, r.resp.Body); got != "hello" {
				t.Errorf("body = %q", got)
			}
			if got := describeFields(r.resp.Trailer); got != cmp.Or(tt.wantTrailer, "[]") {
				t.Errorf("trailer = %q, want %q", got, tt.wantTrailer)
			}
			r.resp.Body.Close()
		})
	}
}

func TestConnLargeBodies(t *testing.T) {
	const size = 4 << 20
	payload := bytes.Repeat([]byte("0123456789abcdef"), size/16)

	t.Run("upload", func(t *testing.T) {
		tc := newTestConn(t, plain(), time.Minute)
		tc.s.handshake()
		req := postReq(func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(payload)), nil
		}, size)
		rt := tc.start(context.Background(), req)
		tc.s.expect("HEADERS 1")
		var got []byte
		for {
			f := tc.s.next()
			if f.typ != http2.FrameData {
				t.Fatalf("got %s, want DATA", f)
			}
			if len(f.data) > _defaultMaxFrame {
				t.Fatalf("DATA of %d bytes", len(f.data))
			}
			got = append(got, f.data...)
			if f.flags.Has(http2.FlagDataEndStream) {
				break
			}
			if len(f.data) > 0 {
				tc.s.check(tc.s.fr.WriteWindowUpdate(0, uint32(len(f.data))))
				tc.s.check(tc.s.fr.WriteWindowUpdate(1, uint32(len(f.data))))
			}
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("server got %d bytes, not the %d sent", len(got), size)
		}
		tc.s.headers(1, true, ":status", "204")
		r := await(t, rt)
		if r.err != nil {
			t.Fatal(r.err)
		}
		r.resp.Body.Close()
	})

	t.Run("download", func(t *testing.T) {
		tc := newTestConn(t, plain(), time.Minute)
		tc.s.handshake()
		rt := tc.start(context.Background(), get("/big"))
		tc.s.expect("HEADERS 1 END_STREAM")
		tc.s.headers(1, false, ":status", "200")
		r := await(t, rt)
		if r.err != nil {
			t.Fatal(r.err)
		}
		body := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(r.resp.Body)
			body <- b
		}()
		connWin, streamWin := _defaultWindow, _defaultWindow
		for sent := 0; sent < size; {
			n := min(_defaultMaxFrame, connWin, streamWin, size-sent)
			if n == 0 {
				f := tc.s.next()
				if f.typ != http2.FrameWindowUpdate {
					t.Fatalf("got %s, want WINDOW_UPDATE", f)
				}
				if f.id == 0 {
					connWin += int(f.incr)
				} else {
					streamWin += int(f.incr)
				}
				continue
			}
			tc.s.check(tc.s.fr.WriteData(1, sent+n == size, payload[sent:sent+n]))
			sent += n
			connWin -= n
			streamWin -= n
		}
		if got := await(t, body); !bytes.Equal(got, payload) {
			t.Fatalf("client read %d bytes, not the %d sent", len(got), size)
		}
		r.resp.Body.Close()
	})
}

func TestConnConcurrentStreams(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 2})
	var rts []chan rtResult
	for range 4 {
		rts = append(rts, tc.start(context.Background(), get("/")))
	}
	tc.s.expect("HEADERS 1 END_STREAM", "HEADERS 3 END_STREAM")
	deadline := time.Now().Add(_testTimeout)
	for uint32(tc.gate.v.Load()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the opens never reached the loop")
		}
		time.Sleep(time.Millisecond)
	}
	// Every request is open now; the two past the limit wait, so the PING's ACK comes
	// before any more HEADERS.
	tc.s.sync()
	tc.s.headers(1, true, ":status", "200")
	tc.s.expect("HEADERS 5 END_STREAM")
	tc.s.headers(3, true, ":status", "200")
	tc.s.expect("HEADERS 7 END_STREAM")
	tc.s.headers(5, true, ":status", "200")
	tc.s.headers(7, true, ":status", "200")
	for _, rt := range rts {
		r := await(t, rt)
		if r.err != nil {
			t.Fatal(r.err)
		}
		r.resp.Body.Close()
	}
}

func TestConnCancelBeforeHead(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	ctx, cancel := context.WithCancel(context.Background())
	rt := tc.start(ctx, get("/slow"))
	tc.s.expect("HEADERS 1 END_STREAM")
	cancel()
	tc.s.expect("RST_STREAM 1 CANCEL")
	if r := await(t, rt); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", r.err)
	}

	// The connection still serves requests.
	rt = tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 3 END_STREAM")
	tc.s.headers(3, true, ":status", "200")
	if r := await(t, rt); r.err != nil {
		t.Fatal(r.err)
	}
}

func TestConnCancelAfterHead(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	ctx, cancel := context.WithCancel(context.Background())
	rt := tc.start(ctx, get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")
	tc.s.headers(1, false, ":status", "200")
	r := await(t, rt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	cancel()
	tc.s.expect("RST_STREAM 1 CANCEL")
	if _, err := r.resp.Body.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read err = %v, want context.Canceled", err)
	}
	r.resp.Body.Close()
}

func TestConnBodyCloseEarly(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")
	tc.s.headers(1, false, ":status", "200")
	r := await(t, rt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	const sent = 40000
	for left := sent; left > 0; left -= min(left, _defaultMaxFrame) {
		tc.s.check(tc.s.fr.WriteData(1, false, make([]byte, min(left, _defaultMaxFrame))))
	}
	tc.s.sync()

	if n, err := io.ReadFull(r.resp.Body, make([]byte, 100)); n != 100 || err != nil {
		t.Fatalf("Read = %d, %v", n, err)
	}
	r.resp.Body.Close()
	// The 100 bytes read and the 39900 dropped return to the connection window, which
	// passed half its size.
	tc.s.expect("RST_STREAM 1 CANCEL", fmt.Sprintf("WINDOW_UPDATE 0 %d", sent))
	if _, err := r.resp.Body.Read(make([]byte, 1)); !errors.Is(err, wire.ErrBodyClosed) {
		t.Fatalf("Read after Close err = %v, want ErrBodyClosed", err)
	}
}

// TestConnBodyCloseDuringRead checks that Close ends a Read that waits, and resets the stream
// once.
func TestConnBodyCloseDuringRead(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")
	tc.s.headers(1, false, ":status", "200")
	r := await(t, rt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := r.resp.Body.Read(make([]byte, 1))
		read <- err
	}()
	time.Sleep(10 * time.Millisecond) // for Read to wait
	r.resp.Body.Close()
	if err := <-read; !errors.Is(err, wire.ErrBodyClosed) {
		t.Errorf("Read err = %v, want ErrBodyClosed", err)
	}
	tc.s.expect("RST_STREAM 1 CANCEL")

	rt = tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 3 END_STREAM") // and no second reset before it
	tc.s.headers(3, true, ":status", "200")
	if r := await(t, rt); r.err != nil {
		t.Fatal(r.err)
	}
}

func TestConnResponseEndsBeforeRequestBody(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	body, pw := pipeBody()
	rt := tc.start(context.Background(), postReq(body, -1))
	tc.s.expect("HEADERS 1")
	tc.s.headers(1, true, ":status", "413")
	tc.s.expect("RST_STREAM 1 NO_ERROR")
	r := await(t, rt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := readAll(t, r.resp.Body); got != "" || r.resp.StatusCode != 413 {
		t.Fatalf("status %d body %q", r.resp.StatusCode, got)
	}
	if _, err := pw.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("request body Write err = %v, want io.ErrClosedPipe", err)
	}
}

func TestConnRequestBodyError(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	body, pw := pipeBody()
	rt := tc.start(context.Background(), postReq(body, -1))
	tc.s.expect("HEADERS 1")
	errDisk := errors.New("disk gone")
	go func() {
		pw.Write([]byte("part"))
		pw.CloseWithError(errDisk)
	}()
	tc.s.expect("DATA 1 4", "RST_STREAM 1 CANCEL")
	if r := await(t, rt); !errors.Is(r.err, errDisk) {
		t.Fatalf("err = %v, want the body's error", r.err)
	}
}

func TestConnGoAway(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) { s.GoAway.Drain = wiredin.DrainClose })
	tc := newTestConn(t, stack, time.Minute)
	tc.s.handshake()
	rt1 := tc.start(context.Background(), get("/1"))
	tc.s.expect("HEADERS 1 END_STREAM")
	rt3 := tc.start(context.Background(), get("/3"))
	tc.s.expect("HEADERS 3 END_STREAM")
	tc.s.check(tc.s.fr.WriteGoAway(1, http2.ErrCodeNo, nil))

	r3 := await(t, rt3)
	var ga *wire.GoAwayError
	if !errors.As(r3.err, &ga) || ga.LastStreamID != 1 {
		t.Fatalf("stream 3 err = %v, want a GOAWAY with last stream 1", r3.err)
	}
	if errors.Is(r3.err, wire.ErrConnClosed) {
		t.Errorf("stream 3 err = %v wraps ErrConnClosed", r3.err)
	}
	tc.s.sync()
	if tc.Reserve() {
		t.Fatal("Reserve() = true while draining")
	}

	tc.s.headers(1, true, ":status", "200")
	if r := await(t, rt1); r.err != nil {
		t.Fatal(r.err)
	}
	tc.s.expect("EOF")
	if err := await(t, tc.gone); !errors.As(err, &ga) {
		t.Fatalf("gone with %v, want the GOAWAY", err)
	}
}

func TestConnRefusedStream(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")
	tc.s.check(tc.s.fr.WriteRSTStream(1, http2.ErrCodeRefusedStream))
	r := await(t, rt)
	var se *wire.StreamError
	if !errors.As(r.err, &se) || se.Code != wire.ErrCodeRefusedStream || !se.Remote {
		t.Fatalf("err = %v, want the server's REFUSED_STREAM", r.err)
	}
}

func TestConnProtocolError(t *testing.T) {
	tests := []struct {
		name  string
		stack wiredin.H2Stack
		want  []string
	}{
		{name: "close", stack: plain(), want: []string{"EOF"}},
		{
			name: "goaway and resets",
			stack: plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAwayAndResets
			}),
			want: []string{"GOAWAY PROTOCOL_ERROR", "RST_STREAM 1 PROTOCOL_ERROR", "EOF"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, tt.stack, time.Minute)
			tc.s.handshake()
			rt := tc.start(context.Background(), get("/"))
			tc.s.expect("HEADERS 1 END_STREAM")
			// A header block interrupted by DATA breaks RFC 9113 6.2.
			tc.s.check(tc.s.fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      1,
				BlockFragment: tc.s.block(":status", "200"),
			}))
			tc.s.check(tc.s.fr.WriteData(1, true, nil))
			tc.s.expect(tt.want...)

			var ce *wire.ConnError
			if r := await(t, rt); !errors.As(r.err, &ce) || ce.Code != wire.ErrCodeProtocol {
				t.Fatalf("err = %v, want a PROTOCOL_ERROR ConnError", r.err)
			}
			if err := await(t, tc.gone); !errors.As(err, &ce) {
				t.Fatalf("gone with %v, want the ConnError", err)
			}
		})
	}
}

func TestConnIdle(t *testing.T) {
	const idle = 50 * time.Millisecond
	goAway := plain(func(s *wiredin.H2Stack) { s.GoAway.OnClose = wiredin.CloseGoAway })

	t.Run("closes at the deadline", func(t *testing.T) {
		tc := newTestConn(t, goAway, idle)
		tc.s.handshake()
		rt := tc.start(context.Background(), get("/"))
		tc.s.expect("HEADERS 1 END_STREAM")
		tc.s.headers(1, true, ":status", "200")
		if r := await(t, rt); r.err != nil {
			t.Fatal(r.err)
		}
		start := time.Now()
		tc.s.expect("GOAWAY NO_ERROR", "EOF")
		if elapsed := time.Since(start); elapsed < idle/2 {
			t.Errorf("closed after %v, before the idle timeout %v", elapsed, idle)
		}
		if err := await(t, tc.gone); !errors.Is(err, errIdle) {
			t.Fatalf("gone with %v, want errIdle", err)
		}
		if tc.Reserve() {
			t.Fatal("Reserve() = true after the idle close")
		}
	})

	t.Run("a reservation holds it open", func(t *testing.T) {
		tc := newTestConn(t, goAway, idle)
		tc.s.handshake()
		if !tc.Reserve() {
			t.Fatal("Reserve() = false")
		}
		time.Sleep(3 * idle)
		resp := make(chan rtResult, 1)
		go func() {
			r, err := tc.RoundTrip(context.Background(), get("/"))
			resp <- rtResult{resp: r, err: err}
		}()
		tc.s.expect("HEADERS 1 END_STREAM")
		tc.s.headers(1, true, ":status", "200")
		if r := await(t, resp); r.err != nil {
			t.Fatal(r.err)
		}
		tc.s.expect("GOAWAY NO_ERROR", "EOF")
	})

	t.Run("a released reservation lets it close", func(t *testing.T) {
		tc := newTestConn(t, goAway, idle)
		tc.s.handshake()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if r := await(t, tc.start(ctx, get("/"))); !errors.Is(r.err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", r.err)
		}
		tc.s.expect("GOAWAY NO_ERROR", "EOF")
	})

	t.Run("0 never closes it", func(t *testing.T) {
		tc := newTestConn(t, goAway, 0)
		tc.s.handshake()
		time.Sleep(3 * idle)
		for id := uint32(1); id <= 3; id += 2 {
			rt := tc.start(context.Background(), get("/"))
			tc.s.expect(fmt.Sprintf("HEADERS %d END_STREAM", id))
			tc.s.headers(id, true, ":status", "200")
			if r := await(t, rt); r.err != nil {
				t.Fatal(r.err)
			}
			time.Sleep(3 * idle)
		}
		select {
		case err := <-tc.gone:
			t.Fatalf("gone with %v, want still open", err)
		default:
		}
	})
}

func TestConnPushPromise(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")

	// The promise's block enters x-pushed into the server's table, split over a
	// CONTINUATION; the response head then refers to it by index.
	block := tc.s.block(":method", "GET", ":scheme", "https", ":authority", _authority,
		":path", "/pushed", "x-pushed", "yes")
	tc.s.check(tc.s.fr.WritePushPromise(http2.PushPromiseParam{
		StreamID:      1,
		PromiseID:     2,
		BlockFragment: block[:5],
	}))
	tc.s.check(tc.s.fr.WriteContinuation(1, true, block[5:]))
	tc.s.expect("RST_STREAM 2 CANCEL")

	tc.s.headers(1, true, ":status", "200", "x-pushed", "yes")
	r := await(t, rt)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := describeFields(r.resp.Header); got != "[x-pushed=yes]" {
		t.Fatalf("header = %q", got)
	}
}

func TestConnClose(t *testing.T) {
	t.Run("streams open", func(t *testing.T) {
		tc := newTestConn(t, plain(), time.Minute)
		tc.s.handshake()
		rt1 := tc.start(context.Background(), get("/"))
		tc.s.expect("HEADERS 1 END_STREAM")
		body, pw := pipeBody()
		rt3 := tc.start(context.Background(), postReq(body, -1))
		tc.s.expect("HEADERS 3")

		tc.Close()
		tc.s.expect("EOF")
		for _, rt := range []chan rtResult{rt1, rt3} {
			if r := await(t, rt); !errors.Is(r.err, wire.ErrConnClosed) ||
				!errors.Is(r.err, errClosed) {
				t.Fatalf("err = %v, want ErrConnClosed wrapping errClosed", r.err)
			}
		}
		if _, err := pw.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("request body Write err = %v, want io.ErrClosedPipe", err)
		}
		if err := await(t, tc.gone); !errors.Is(err, errClosed) {
			t.Fatalf("gone with %v, want errClosed", err)
		}
		if tc.Reserve() {
			t.Fatal("Reserve() = true after Close")
		}
	})

	t.Run("mid body", func(t *testing.T) {
		tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
			s.GoAway.OnClose = wiredin.CloseGoAway
		}), time.Minute)
		tc.s.handshake()
		rt := tc.start(context.Background(), get("/"))
		tc.s.expect("HEADERS 1 END_STREAM")
		tc.s.headers(1, false, ":status", "200")
		r := await(t, rt)
		if r.err != nil {
			t.Fatal(r.err)
		}
		read := make(chan error, 1)
		go func() {
			_, err := io.ReadAll(r.resp.Body)
			read <- err
		}()
		tc.Close()
		tc.s.expect("GOAWAY NO_ERROR", "EOF")
		if err := await(t, read); !errors.Is(err, errClosed) {
			t.Fatalf("Read err = %v, want errClosed", err)
		}
		r.resp.Body.Close()
	})

	t.Run("after the server's FIN", func(t *testing.T) {
		tc := newTestConn(t, plain(), time.Minute)
		tc.s.handshake()
		rt := tc.start(context.Background(), get("/"))
		tc.s.expect("HEADERS 1 END_STREAM")
		tc.s.nc.Close()
		r := await(t, rt)
		if !errors.Is(r.err, wire.ErrConnClosed) || !errors.Is(r.err, errConnLost) {
			t.Fatalf("err = %v, want ErrConnClosed wrapping errConnLost", r.err)
		}
		if err := await(t, tc.gone); !errors.Is(err, errConnLost) {
			t.Fatalf("gone with %v, want errConnLost", err)
		}
		tc.Close()
	})
}

// TestLoopOpensWithFirstChunk checks that a body's start that came with the open goes out in
// the HEADERS' write, whatever the server sends next.
func TestLoopOpensWithFirstChunk(t *testing.T) {
	stack := plain(func(s *wiredin.H2Stack) { s.Writes.HeadersWithBody = true })
	h := newHarness(t, stack)
	l := &loop{c: &Conn{}, m: h.m, calls: make(map[uint32]*call)}
	if !l.c.Reserve() {
		t.Fatal("Reserve() = false")
	}
	cl := newCall()
	h.run(
		func(h *harness) {
			l.apply(h.now, opOpen{cl: cl, req: post(10), first: &opSend{
				cl: cl, p: make([]byte, 10), end: true,
			}})
		},
		recv(settings()),
	)
	assertLines(t, "writes", h.writes,
		[]string{_preface, _postSent + "; DATA 1 10 END_STREAM", _ack})
	if r := <-cl.sent; r.n != 10 || !r.done || r.err != nil {
		t.Errorf("answer = %+v, want 10 bytes and done", r)
	}
}

func TestAwaitFirst(t *testing.T) {
	cl, c, ctx := newCall(), &Conn{looped: make(chan struct{})}, context.Background()
	if o := c.awaitFirst(ctx, cl); o != nil {
		t.Errorf("awaitFirst() = %+v for a body that is not ready, want nil", o)
	}
	cl.first <- opSend{end: true}
	if o := c.awaitFirst(ctx, cl); o == nil || !o.end {
		t.Errorf("awaitFirst() = %+v, want the first chunk", o)
	}
	close(cl.first)
	if o := c.awaitFirst(ctx, cl); o != nil {
		t.Errorf("awaitFirst() = %+v for a body that failed, want nil", o)
	}
}

// TestConnSlowBody checks a request whose body has nothing yet: its HEADERS wait until the
// connection writes something else, which is not held back.
func TestConnSlowBody(t *testing.T) {
	tc := newTestConn(t, plain(func(s *wiredin.H2Stack) { s.Writes.HeadersWithBody = true }),
		time.Minute)
	tc.s.handshake()
	body, pw := pipeBody()
	rt := tc.start(context.Background(), postReq(body, 4))
	// The PING may overtake the open, so ask until the HEADERS come along.
	for f := (sframe{}); f.typ != http2.FrameHeaders; {
		tc.s.check(tc.s.fr.WritePing(false, [8]byte{7}))
		if f = tc.s.next(); f.typ == http2.FrameHeaders {
			tc.s.expect("PING ACK")
		}
	}
	if _, err := pw.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	tc.s.expect("DATA 1 4 END_STREAM")
	tc.s.headers(1, true, ":status", "200")
	if r := await(t, rt); r.err != nil {
		t.Fatal(r.err)
	}
}

// TestConnAbort checks that Abort closes the connection with nothing written, where the
// stack's own close sends a GOAWAY.
func TestConnAbort(t *testing.T) {
	tc := newTestConn(t, plain(func(s *wiredin.H2Stack) {
		s.GoAway.OnClose = wiredin.CloseGoAwayAlways
	}), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")
	tc.Abort()
	tc.s.expect("EOF")
	if r := await(t, rt); !errors.Is(r.err, wire.ErrConnClosed) {
		t.Errorf("err = %v, want ErrConnClosed", r.err)
	}
}

func TestConnRetire(t *testing.T) {
	tc := newTestConn(t, plain(), time.Minute)
	tc.s.handshake()
	rt := tc.start(context.Background(), get("/"))
	tc.s.expect("HEADERS 1 END_STREAM")
	tc.Retire()
	if tc.Reserve() {
		t.Error("Reserve() = true after Retire")
	}
	tc.s.headers(1, true, ":status", "200")
	if r := await(t, rt); r.err != nil {
		t.Errorf("err = %v, want the open stream answered", r.err)
	}
}

// notifyConn is a pipe that logs how its owner closes it.
type notifyConn struct {
	net.Conn
	mu  sync.Mutex
	log []string
}

func (c *notifyConn) CloseSocket() { c.note("socket"); c.Conn.Close() }

func (c *notifyConn) Close() error { c.note("close"); return c.Conn.Close() }

func (c *notifyConn) note(s string) {
	c.mu.Lock()
	c.log = append(c.log, s)
	c.mu.Unlock()
}

// TestConnErrorNoNotify checks that a connection error closes the socket under TLS, and so
// sends no close_notify, only under GoAwayPolicy.ErrorNoNotify.
func TestConnErrorNoNotify(t *testing.T) {
	tests := []struct {
		name     string
		noNotify bool
		provoke  func(*fakeServer)
		want     []string
	}{
		{name: "error", noNotify: true, want: []string{"socket", "close"},
			provoke: func(s *fakeServer) {
				s.check(s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5)))
				s.expect("GOAWAY FRAME_SIZE_ERROR", "EOF")
			}},
		{name: "error, notifying", want: []string{"close"},
			provoke: func(s *fakeServer) {
				s.check(s.fr.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5)))
				s.expect("GOAWAY FRAME_SIZE_ERROR", "EOF")
			}},
		{name: "own close", noNotify: true, want: []string{"close"},
			provoke: func(*fakeServer) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nc *notifyConn
			tc := newTestConnOver(t, plain(func(s *wiredin.H2Stack) {
				s.GoAway.OnError = wiredin.ErrorGoAway
				s.GoAway.ErrorNoNotify = tt.noNotify
			}), time.Minute, func(c net.Conn) net.Conn {
				nc = &notifyConn{Conn: c}
				return nc
			})
			tc.s.handshake()
			tt.provoke(tc.s)
			tc.Close()
			nc.mu.Lock()
			defer nc.mu.Unlock()
			if !slices.Equal(nc.log, tt.want) {
				t.Errorf("closed by %q, want %q", nc.log, tt.want)
			}
		})
	}
}

// TestConnDataFilled checks OkHttp's DATA: whole 16 KiB frames, however small the body's
// reads are, and the rest at its end.
func TestConnDataFilled(t *testing.T) {
	tests := []struct {
		name string
		data wiredin.DataWrite
		want []string
	}{
		{name: "filled", data: wiredin.DataFilled,
			want: []string{"HEADERS 1", "DATA 1 16384", "DATA 1 3616 END_STREAM"}},
		{name: "at once", data: wiredin.DataAtOnce,
			want: []string{"HEADERS 1", "DATA 1 5000", "DATA 1 5000", "DATA 1 5000",
				"DATA 1 5000 END_STREAM"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := newTestConn(t, plain(func(s *wiredin.H2Stack) { s.Writes.Data = tt.data }),
				time.Minute)
			tc.s.handshake()
			part := strings.Repeat("x", 5000)
			rt := tc.start(context.Background(), postReq(chunked(part, part, part, part), -1))
			tc.s.expect(tt.want...)
			tc.s.headers(1, true, ":status", "200")
			if r := await(t, rt); r.err != nil {
				t.Fatal(r.err)
			}
		})
	}
}

// recordConn logs each socket write as the length of each record in it.
type recordConn struct {
	net.Conn // nil: the methods writeOne never calls
	writes   [][]int
}

func (c *recordConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, []int{len(p)})
	return len(p), nil
}

func (c *recordConn) WriteRecords(records ...[]byte) error {
	var lens []int
	for _, r := range records {
		lens = append(lens, len(r))
	}
	c.writes = append(c.writes, lens)
	return nil
}

func TestWriteOneControlRecords(t *testing.T) {
	var flight []byte
	flight = append(flight, _clientPreface...)
	flight = appendSettings(flight, nil)
	flight = appendWindowUpdate(flight, 0, 1)
	flight = appendHeaders(flight, 1, flagEndHeaders, nil, []byte{0x82})
	flight = appendData(flight, 1, true, make([]byte, 10))
	var abort []byte
	abort = appendGoAway(abort, wire.ErrCodeProtocol, "")
	abort = appendRSTStream(abort, 1, wire.ErrCodeProtocol)

	tests := []struct {
		name    string
		records bool
		give    []byte
		want    []int
	}{
		{
			name:    "preface, control frames and a request's frames each end a record",
			records: true,
			give:    flight,
			want:    []int{24, 9, 13, 10 + 19},
		},
		{name: "GOAWAY and RST_STREAM as two", records: true, give: abort, want: []int{17, 13}},
		{name: "one record without ControlRecords", give: abort, want: []int{30}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &recordConn{}
			c := &Conn{nc: nc, controlRecords: tt.records}
			if err := c.writeOne(tt.give); err != nil {
				t.Fatal(err)
			}
			if len(nc.writes) != 1 || !slices.Equal(nc.writes[0], tt.want) {
				t.Errorf("writes = %v, want one of records %v", nc.writes, tt.want)
			}
		})
	}
}
