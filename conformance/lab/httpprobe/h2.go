package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

const (
	_defaultWindow   = 65535
	_defaultMaxFrame = 16384
	_pushedStream    = 2
)

var _errPreface = errors.New("bad client preface")

// h2conn is the serving side of one HTTP/2 connection. A reader goroutine
// records each client frame as it arrives; the loop in serveH2 owns
// everything here and decides what to write.
type h2conn struct {
	*session
	p probe

	buf     bytes.Buffer
	w       *http2.Framer // writes into buf
	pending []transcript.H2Frame
	enc     *hpack.Encoder
	encBuf  bytes.Buffer

	prefaceSent bool
	acks        int
	pingAcks    [][8]byte
	refills     []refill
	resets      []uint32 // streams to refuse
	resetCode   http2.ErrCode
	later       func()           // what twistShutWindow and twistDrop do
	laterAt     <-chan time.Time // when

	peerWindow   int64 // the client's SETTINGS_INITIAL_WINDOW_SIZE
	peerMaxFrame int64
	connWindow   int64
	streams      map[uint32]*h2stream
	order        []uint32 // in the order the client opened them
	first        uint32   // the first stream answered
	twisted      bool
	goAwayLast   uint32           // nonzero once GOAWAY went out
	faulted      *h2stream        // whose response a fault follows
	faultStep    func(*h2stream)  // what comes next for it, nil when nothing does
	faultNext    <-chan time.Time // when

	closeHow string // set when the probe ends the connection
	dead     bool   // a write failed; the reader will say why
	err      error  // the probe's own failure
}

type refill struct {
	stream uint32
	n      uint32
}

type h2stream struct {
	id              uint32
	path, authority string
	headersDone     bool
	requestDone     bool
	ignored         bool // refused, reset or past a GOAWAY
	started         bool
	body            []byte // left to send
	window          int64
	done            bool
}

type readEvent struct {
	f   transcript.ClientFrame
	err error
}

func serveH2(s *session, p probe) {
	c := &h2conn{
		session:      s,
		p:            p,
		peerWindow:   _defaultWindow,
		peerMaxFrame: _defaultMaxFrame,
		connWindow:   _defaultWindow,
		streams:      map[uint32]*h2stream{},
	}
	c.w = http2.NewFramer(&c.buf, nil)
	c.enc = hpack.NewEncoder(&c.encBuf)

	// Without a delay the server's SETTINGS go out before any client frame
	// is read, so every client frame lands after them. The delay runs from
	// the client's first frame: Chrome may hold a spare connection silent for
	// longer than that before it uses it.
	var settings <-chan time.Time
	if p.settingsDelay == 0 && p.twist != twistNoSettings {
		c.sendPreface()
	}

	events := make(chan readEvent)
	quit := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() { c.read(events, quit) })
	defer func() {
		close(quit)
		s.raw.Close() // ends a read in flight
		wg.Wait()
	}()
	for {
		c.act()
		switch {
		case c.err != nil:
			s.end("error", "probe: "+c.err.Error())
			return
		case c.closeHow != "":
			s.end(c.closeHow, "")
			return
		}
		select {
		case <-s.ctx.Done():
			s.endRead(s.ctx.Err())
			return
		case <-settings:
			settings = nil
			c.sendPreface()
		case <-c.faultNext:
			step := c.faultStep
			c.faultStep, c.faultNext = nil, nil
			if !c.dead {
				step(c.faulted)
			}
		case <-c.laterAt:
			c.laterAt = nil
			if !c.dead {
				c.later()
			}
		case ev := <-events:
			if ev.err != nil {
				s.endRead(ev.err)
				return
			}
			if p.settingsDelay > 0 && len(c.rec.Frames) == 0 {
				settings = time.After(p.settingsDelay)
			}
			c.handle(ev.f)
		}
	}
}

// read records the client's frames as they arrive, walking header blocks,
// until a read fails or quit closes.
func (c *h2conn) read(events chan<- readEvent, quit <-chan struct{}) {
	send := func(ev readEvent) bool {
		select {
		case events <- ev:
			return true
		case <-quit:
			return false
		}
	}
	var preface [len(http2.ClientPreface)]byte
	if _, err := io.ReadFull(c.in, preface[:]); err != nil {
		send(readEvent{err: err})
		return
	}
	if string(preface[:]) != http2.ClientPreface {
		send(readEvent{err: fmt.Errorf("%w: %q", _errPreface, preface[:])})
		return
	}
	fr := http2.NewFramer(nil, c.in)
	fr.SetMaxReadFrameSize(1<<24 - 1)
	fr.AllowIllegalReads = true
	walker := transcript.NewHPACKWalker(4096)
	var block []byte
	for {
		f, err := fr.ReadFrame()
		at, sb := c.since(), c.sent.Load()
		var se http2.StreamError
		if errors.As(err, &se) {
			// The frame was invalid for its stream only; note it and go on.
			cf := transcript.ClientFrame{At: at, ServerBytes: sb, H2Frame: transcript.H2Frame{Type: "STREAM_ERROR", Stream: se.StreamID, Error: se.Code.String()}}
			if !send(readEvent{f: cf}) {
				return
			}
			continue
		}
		if err != nil {
			send(readEvent{err: err})
			return
		}
		cf := transcript.ClientFrame{At: at, ServerBytes: sb, H2Frame: describe(f)}
		ended := false
		switch f := f.(type) {
		case *http2.HeadersFrame:
			block, ended = append(block[:0], f.HeaderBlockFragment()...), f.HeadersEnded()
		case *http2.PushPromiseFrame:
			block, ended = append(block[:0], f.HeaderBlockFragment()...), f.HeadersEnded()
		case *http2.ContinuationFrame:
			block, ended = append(block, f.HeaderBlockFragment()...), f.HeadersEnded()
		}
		if ended {
			cf.Fields, err = walker.Walk(block)
			if err != nil {
				cf.HPACKError = err.Error()
			}
		}
		if !send(readEvent{f: cf}) {
			return
		}
	}
}

// describe copies what a frame says; the Framer reuses its buffers.
func describe(f http2.Frame) transcript.H2Frame {
	h := f.Header()
	out := transcript.H2Frame{Type: h.Type.String(), Flags: uint8(h.Flags), Stream: h.StreamID, Len: int(h.Length)}
	switch f := f.(type) {
	case *http2.SettingsFrame:
		for i := range f.NumSettings() {
			s := f.Setting(i)
			out.Settings = append(out.Settings, transcript.H2Setting{ID: uint16(s.ID), Value: s.Val})
		}
	case *http2.WindowUpdateFrame:
		out.Increment = f.Increment
	case *http2.PriorityFrame:
		out.Priority = priority(f.PriorityParam)
	case *http2.HeadersFrame:
		if f.HasPriority() {
			out.Priority = priority(f.Priority)
		}
	case *http2.PingFrame:
		out.Ping = hex.EncodeToString(f.Data[:])
	case *http2.RSTStreamFrame:
		out.Error = f.ErrCode.String()
	case *http2.GoAwayFrame:
		out.Last, out.Error, out.Debug = f.LastStreamID, f.ErrCode.String(), string(f.DebugData())
	case *http2.PushPromiseFrame:
		out.Promised = f.PromiseID
	}
	return out
}

func priority(p http2.PriorityParam) *transcript.H2Priority {
	return &transcript.H2Priority{Dep: p.StreamDep, Exclusive: p.Exclusive, Weight: p.Weight}
}

// handle updates the connection's state for one client frame; act writes.
func (c *h2conn) handle(f transcript.ClientFrame) {
	c.rec.Frames = append(c.rec.Frames, f)
	c.last = f.At
	st := c.streams[f.Stream]
	switch f.Type {
	case "SETTINGS":
		if f.Flags&uint8(http2.FlagSettingsAck) == 0 {
			c.acks++
			c.applySettings(f.Settings)
		}
	case "PING":
		if f.Flags&uint8(http2.FlagPingAck) == 0 && !c.p.mutePings {
			var d [8]byte
			b, _ := hex.DecodeString(f.Ping) // describe wrote it
			copy(d[:], b)
			c.pingAcks = append(c.pingAcks, d)
		}
	case "WINDOW_UPDATE":
		switch {
		case f.Stream == 0:
			c.connWindow += int64(f.Increment)
		case st != nil:
			st.window += int64(f.Increment)
		}
	case "HEADERS":
		if st == nil {
			st = c.open(f.Stream, fieldValue(f.Fields, ":method"), fieldValue(f.Fields, ":path"))
		}
		st.requestDone = st.requestDone || f.Flags&uint8(http2.FlagHeadersEndStream) != 0
		c.headers(st, f)
	case "CONTINUATION":
		if st != nil {
			c.headers(st, f)
		}
	case "DATA":
		if f.Len > 0 {
			c.refills = append(c.refills, refill{n: uint32(f.Len)})
			if st != nil && !st.ignored && f.Flags&uint8(http2.FlagDataEndStream) == 0 {
				c.refills = append(c.refills, refill{stream: f.Stream, n: uint32(f.Len)})
			}
		}
		if st != nil && f.Flags&uint8(http2.FlagDataEndStream) != 0 {
			st.requestDone = true
		}
	case "RST_STREAM":
		if st != nil {
			st.ignored, st.done = true, true
		}
	}
}

func (c *h2conn) applySettings(settings []transcript.H2Setting) {
	for _, s := range settings {
		switch http2.SettingID(s.ID) {
		case http2.SettingInitialWindowSize:
			for _, st := range c.streams {
				st.window += int64(s.Value) - c.peerWindow
			}
			c.peerWindow = int64(s.Value)
		case http2.SettingMaxFrameSize:
			c.peerMaxFrame = int64(s.Value)
		case http2.SettingHeaderTableSize:
			c.enc.SetMaxDynamicTableSizeLimit(s.Value)
		}
	}
}

func (c *h2conn) open(id uint32, method, path string) *h2stream {
	st := &h2stream{id: id, window: c.peerWindow}
	c.rec.Page = c.rec.Page || len(c.order) == 0 && isPage(path)
	c.streams[id] = st
	c.order = append(c.order, id)
	switch {
	case c.goAwayLast != 0 && id > c.goAwayLast:
		st.ignored = true
	case c.rec.Page:
		if !c.prefaceSent && c.p.twist == twistNoSettings {
			c.sendPreface()
		}
	case c.p.twist == twistNoSettings:
		c.prefaceSent = true // and its SETTINGS never come
		c.acks = 0           // a SETTINGS ACK would come first
	case c.p.twist == twistRefuse && len(c.order) == 1, c.p.twist == twistRefuseAll,
		path == _h1RequiredPath, c.p.twist == twistH1Required,
		c.p.twist == twistResetSecond && len(c.order) == 2:
		st.ignored = true
		c.resetCode = http2.ErrCodeRefusedStream
		switch {
		case path == _h1RequiredPath, c.p.twist == twistH1Required:
			c.resetCode = http2.ErrCodeHTTP11Required
		case c.p.twist == twistResetSecond:
			c.resetCode = http2.ErrCodeInternal
		}
		c.resets = append(c.resets, id)
	case c.p.twist == twistRefuse && len(c.order) == 3,
		c.p.twist == twistStalePost && method == "POST" && len(c.order) > 1:
		c.closeHow = "server"
	}
	return st
}

func fieldValue(fields []transcript.HPACKField, name string) string {
	for _, h := range fields {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

func (c *h2conn) headers(st *h2stream, f transcript.ClientFrame) {
	if f.Flags&uint8(http2.FlagHeadersEndHeaders) == 0 {
		return
	}
	st.headersDone = true
	for _, h := range f.Fields {
		switch h.Name {
		case ":path":
			st.path = h.Value
		case ":authority":
			st.authority = h.Value
		}
	}
}

func (c *h2conn) sendPreface() {
	c.prefaceSent = true
	c.check(c.w.WriteSettings(c.p.settings...))
	var settings []transcript.H2Setting
	for _, s := range c.p.settings {
		settings = append(settings, transcript.H2Setting{ID: uint16(s.ID), Value: s.Val})
	}
	c.note(transcript.H2Frame{Type: "SETTINGS", Len: 6 * len(settings), Settings: settings})
	c.flush()
}

// act writes what the state owes the client: acks, refills, refusals,
// responses and as much body as the windows allow.
func (c *h2conn) act() {
	if !c.prefaceSent || c.dead || c.err != nil || c.closeHow != "" {
		return
	}
	for ; c.acks > 0; c.acks-- {
		c.check(c.w.WriteSettingsAck())
		c.note(transcript.H2Frame{Type: "SETTINGS", Flags: uint8(http2.FlagSettingsAck)})
	}
	for _, d := range c.pingAcks {
		c.check(c.w.WritePing(true, d))
		c.note(transcript.H2Frame{Type: "PING", Flags: uint8(http2.FlagPingAck), Len: 8, Ping: hex.EncodeToString(d[:])})
	}
	c.pingAcks = nil
	for _, r := range c.refills {
		c.check(c.w.WriteWindowUpdate(r.stream, r.n))
		c.note(transcript.H2Frame{Type: "WINDOW_UPDATE", Stream: r.stream, Len: 4, Increment: r.n})
	}
	c.refills = nil
	for _, id := range c.resets {
		c.check(c.w.WriteRSTStream(id, c.resetCode))
		c.note(transcript.H2Frame{Type: "RST_STREAM", Stream: id, Len: 4, Error: c.resetCode.String()})
	}
	c.resets = nil
	for _, id := range c.order {
		if st := c.streams[id]; st.headersDone && st.requestDone && !st.started && !st.ignored {
			c.respond(st)
		}
	}
	c.pump()
	c.flush()
}

func (c *h2conn) respond(st *h2stream) {
	st.started = true
	ctype, body := response(c.rec.SNI, st.path)
	if c.p.twist == twistFlood && !c.rec.Page {
		body = make([]byte, _floodSize)
	}
	st.body = body
	if c.first == 0 {
		c.first = st.id
		if c.p.twist == twistPush && !c.rec.Page {
			block := c.block(
				hpack.HeaderField{Name: ":method", Value: "GET"},
				hpack.HeaderField{Name: ":scheme", Value: "https"},
				hpack.HeaderField{Name: ":authority", Value: st.authority},
				hpack.HeaderField{Name: ":path", Value: "/pushed"},
			)
			c.check(c.w.WritePushPromise(http2.PushPromiseParam{StreamID: st.id, PromiseID: _pushedStream, BlockFragment: block, EndHeaders: true}))
			c.note(transcript.H2Frame{Type: "PUSH_PROMISE", Flags: uint8(http2.FlagPushPromiseEndHeaders), Stream: st.id, Len: 4 + len(block), Promised: _pushedStream})
		}
	}
	block := c.block(
		hpack.HeaderField{Name: ":status", Value: "200"},
		hpack.HeaderField{Name: "content-type", Value: ctype},
		hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(st.body))},
	)
	c.check(c.w.WriteHeaders(http2.HeadersFrameParam{StreamID: st.id, BlockFragment: block, EndHeaders: true}))
	c.note(transcript.H2Frame{Type: "HEADERS", Flags: uint8(http2.FlagHeadersEndHeaders), Stream: st.id, Len: len(block)})
}

func (c *h2conn) block(fields ...hpack.HeaderField) []byte {
	c.encBuf.Reset()
	for _, f := range fields {
		c.check(c.enc.WriteField(f))
	}
	return bytes.Clone(c.encBuf.Bytes())
}

// pump sends DATA, a frame per write and a frame per stream in turn, until
// every window or body is spent.
func (c *h2conn) pump() {
	for progress := true; progress && !c.dead && c.err == nil; {
		progress = false
		for _, id := range c.order {
			st := c.streams[id]
			if !st.started || st.done {
				continue
			}
			window := min(st.window, c.connWindow)
			if c.p.twist == twistFlood {
				window = st.window
			}
			n := min(int64(len(st.body)), window, c.peerMaxFrame)
			last := n == int64(len(st.body))
			if n <= 0 && !last {
				continue
			}
			malformed := false
			_, fault := c.fault(st)
			if last && st.id == c.first && !c.twisted {
				c.twisted = true
				malformed = c.twistLast(st)
			}
			ended := last && !malformed && fault == nil
			c.check(c.w.WriteData(st.id, ended, st.body[:n]))
			flags := uint8(0)
			if ended {
				flags = uint8(http2.FlagDataEndStream)
			}
			c.note(transcript.H2Frame{Type: "DATA", Flags: flags, Stream: st.id, Len: int(n)})
			switch {
			case malformed:
				c.check(c.w.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 5)))
				c.note(transcript.H2Frame{Type: "SETTINGS", Len: 5})
			case last && fault != nil:
				c.faulted, c.faultStep, c.faultNext = st, c.writeFault, time.After(_faultPause)
			}
			st.body = st.body[n:]
			st.window -= n
			c.connWindow -= n
			st.done = last
			c.flush()
			progress = true
			if last && st.id == c.first && !c.rec.Page {
				c.schedule()
			}
		}
	}
}

// schedule sets what follows the first response a second later.
func (c *h2conn) schedule() {
	switch c.p.twist {
	case twistShutWindow:
		c.later = func() {
			s := http2.Setting{ID: http2.SettingInitialWindowSize, Val: _defaultWindow}
			c.check(c.w.WriteSettings(s))
			c.note(transcript.H2Frame{Type: "SETTINGS", Len: 6, Settings: []transcript.H2Setting{{ID: uint16(s.ID), Value: s.Val}}})
			c.flush()
		}
	case twistDrop:
		c.later = func() {
			c.hangUp()
			c.dead = true
		}
	default:
		return
	}
	c.laterAt = time.After(time.Second)
}

// twistLast writes what the probe puts ahead of the first response's last
// DATA, and reports whether that DATA is to be followed by a malformed frame
// in place of END_STREAM.
func (c *h2conn) twistLast(st *h2stream) bool {
	twist := c.p.twist
	if c.rec.Page {
		twist = twistGoAway
	}
	switch twist {
	case twistTableSize:
		s := http2.Setting{ID: http2.SettingHeaderTableSize, Val: 1024}
		c.check(c.w.WriteSettings(s))
		c.note(transcript.H2Frame{Type: "SETTINGS", Len: 6, Settings: []transcript.H2Setting{{ID: uint16(s.ID), Value: s.Val}}})
	case twistGoAway:
		c.goAwayLast = st.id
		c.check(c.w.WriteGoAway(st.id, http2.ErrCodeNo, nil))
		c.note(transcript.H2Frame{Type: "GOAWAY", Len: 8, Last: st.id, Error: http2.ErrCodeNo.String()})
	case twistMalformed:
		return true
	}
	return false
}

// note records a frame just written to buf; flush stamps it.
func (c *h2conn) note(f transcript.H2Frame) { c.pending = append(c.pending, f) }

func (c *h2conn) flush() {
	if c.buf.Len() == 0 || c.dead {
		return
	}
	end, err := c.write(c.buf.Bytes())
	for _, f := range c.pending {
		c.rec.Server = append(c.rec.Server, transcript.ServerFrame{At: c.last, End: end, H2Frame: f})
	}
	c.pending = nil
	c.buf.Reset()
	if err != nil {
		c.dead = true
	}
}

func (c *h2conn) check(err error) {
	if err != nil && c.err == nil {
		c.err = err
	}
}
