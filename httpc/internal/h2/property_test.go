package h2

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// TestMachineProperties runs checkMachine over seeded random scripts.
func TestMachineProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	script := make([]byte, 600)
	for range 3000 {
		for i := range script {
			script[i] = byte(r.Uint32())
		}
		checkMachine(t, script)
		if t.Failed() {
			t.Fatalf("script %x", script)
		}
	}
}

func FuzzMachine(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{0xff, 0x13, 0x02, 0x00, 0x00, 0x01, 0x40, 0x05, 0x05, 0x06, 0x01, 0x30})
	f.Add([]byte("an h2 connection that opens, sends, receives and resets streams at random"))
	f.Fuzz(checkMachine)
}

// peerStream is one stream as the server sees it.
type peerStream struct {
	send        int64 // what the client may still send
	recv        int64 // what the server may still send
	clientEnded bool
	serverEnded bool
	headSent    bool
	reset       bool
	unread      int64 // body bytes the client received and has not consumed
}

func (s *peerStream) active() bool { return !s.reset && !(s.clientEnded && s.serverEnded) }

// peer is a server that honours every window the client advertises, and checks what the
// client writes against the rules a server enforces.
type peer struct {
	t          testing.TB
	stack      wiredin.H2Stack
	settingsIn bool // the client has the server's first SETTINGS
	initial    int64
	maxFrame   int
	limit      int
	connSend   int64
	connRecv   int64
	ownInitial int64
	streams    map[uint32]*peerStream
	lastID     uint32
	blockID    uint32
	ping       *[8]byte // the client's last PING payload
	ended      bool
}

// checkMachine drives a machine through the operations script encodes and fails t when
// the client breaks a rule: DATA beyond a window or the max frame size, a stream id
// reused or out of order, a stream past the server's limit, an error raised against a
// server that keeps every rule, or a frame after the connection ended.
func checkMachine(t *testing.T, script []byte) {
	in := script
	next := func() int {
		if len(in) == 0 {
			return 0
		}
		b := in[0]
		in = in[1:]
		return int(b)
	}
	upTo := func(n int) int { return (next()<<8 | next()) % (n + 1) }

	stack := propertyStack(next)
	p := &peer{
		t:          t,
		stack:      stack,
		initial:    _defaultWindow,
		maxFrame:   _defaultMaxFrame,
		limit:      _defaultMaxStreams,
		connSend:   _defaultWindow,
		connRecv:   _defaultWindow + int64(stack.ConnWindowIncrement),
		ownInitial: _defaultWindow,
		streams:    make(map[uint32]*peerStream),
	}
	for _, s := range stack.Settings {
		if s.ID == wiredin.SettingInitialWindowSize {
			p.ownInitial = int64(s.Value)
		}
	}
	now := _t0
	m := newMachine(stack, _idle, now)
	var opened []uint32
	terminal := make(map[uint32]bool)
	p.check(m.flush())

	for len(in) > 0 && m.ended() == nil {
		op := next() % 14
		if !p.settingsIn && op >= 2 && op <= 9 {
			op = 2 // a server's first frame is its SETTINGS
		}
		switch op {
		case 0, 1:
			req := get("/")
			if next()%2 == 0 {
				req = post(int64(upTo(100000)))
			}
			id, err := m.open(now, req)
			if err == nil {
				if len(opened) > 0 && id <= opened[len(opened)-1] {
					t.Errorf("open returned %d after %d", id, opened[len(opened)-1])
				}
				opened = append(opened, id)
			}
		case 2:
			p.sendSettings(m, now, next, upTo)
		case 3:
			p.sendWindowUpdate(m, now, next, upTo)
		case 4:
			if id, s := p.pick(next, func(s *peerStream) bool {
				return s.active() && !s.headSent
			}); s != nil {
				s.headSent = true
				s.serverEnded = next()%4 == 0
				m.onFrame(now, head(id, "200", s.serverEnded))
			}
		case 5:
			p.sendData(m, now, next, upTo)
		case 6:
			if id, s := p.pick(next, func(s *peerStream) bool { return s.unread > 0 }); s != nil {
				n := 1 + upTo(int(s.unread)-1)
				s.unread -= int64(n)
				m.consumed(now, id, n)
			}
		case 7:
			if id, s := p.pick(next, (*peerStream).active); s != nil {
				s.reset = true
				m.onFrame(now, inRSTStream{id: id, code: wire.ErrCodeCancel})
			}
		case 8:
			last := uint32(upTo(int(p.lastID)))
			for id, s := range p.streams {
				if id > last {
					s.reset = true
				}
			}
			m.onFrame(now, inGoAway{lastID: last, code: wire.ErrCodeNo})
		case 9:
			if p.ping != nil {
				m.onFrame(now, inPing{ack: true, data: *p.ping})
				p.ping = nil
			}
		case 10, 11:
			if len(opened) > 0 {
				id := opened[next()%len(opened)]
				buf := make([]byte, upTo(40000))
				end := next()%2 == 0
				n, done, err := m.send(now, id, buf, end)
				if err == nil && (n < 0 || n > len(buf)) {
					t.Errorf("send of %d returned %d", len(buf), n)
				}
				if done && (!end || n != len(buf)) {
					t.Errorf("send of %d (end %t) returned %d and done", len(buf), end, n)
				}
				if err == nil && end && len(buf) > 0 && n == len(buf) && !done {
					t.Errorf("send of all %d with end returned not done", n)
				}
			}
		case 12:
			if len(opened) > 0 {
				m.reset(now, opened[next()%len(opened)], wire.ErrCodeCancel)
			}
		case 13:
			now = now.Add(time.Duration(upTo(3000)) * time.Millisecond)
			if next()%16 == 0 {
				m.close(now)
			} else {
				m.tick(now)
			}
		}
		p.check(m.flush())
		for _, d := range m.deliveries() {
			p.checkDelivery(d, terminal)
		}
	}
	var ce *wire.ConnError
	if errors.As(m.ended(), &ce) {
		t.Errorf("connection error against a server that keeps every rule: %v", ce)
	}
	if p.ended {
		m.onFrame(now, inPing{})
		m.consumed(now, 1, 1)
		p.check(m.flush())
	}
}

func propertyStack(next func() int) wiredin.H2Stack {
	knobs := next() | next()<<8
	s := plain(func(s *wiredin.H2Stack) {
		s.FirstStreamID = uint32(1 + 2*(knobs&1))
		s.EndStreamAlone = knobs&2 != 0
		s.Flow.UpdateDivisor = []uint32{0, 2, 8, 64}[knobs>>2&3]
		s.ConnWindowIncrement = []uint32{0, 100000, 1 << 20, 0}[knobs>>4&3]
		switch knobs >> 6 & 3 {
		case 1:
			s.Settings = []wiredin.H2Setting{{ID: wiredin.SettingInitialWindowSize, Value: 1000}}
		case 2:
			s.Settings = []wiredin.H2Setting{
				{ID: wiredin.SettingInitialWindowSize, Value: 1 << 20},
			}
		}
		if knobs&(1<<8) != 0 {
			s.Ping = &wiredin.RTTProbe{
				Burst:             knobs >> 9 & 3,
				Interval:          time.Second,
				Payload:           wiredin.PayloadCountDown,
				CarryWindowUpdate: knobs&(1<<11) != 0,
			}
			s.Flow.Growth = &wiredin.WindowGrowth{Max: 1 << 21}
		}
		if knobs&(1<<12) != 0 {
			s.Start = wiredin.StartAfterSettings
		}
		if knobs&(1<<13) != 0 {
			s.Priority = &wiredin.H2Priority{}
		}
		if knobs&(1<<14) != 0 {
			s.GoAway = wiredin.GoAwayPolicy{
				Drain:   wiredin.DrainClose,
				OnError: wiredin.ErrorGoAwayAndResets,
				OnClose: wiredin.CloseGoAway,
			}
		}
	})
	return s
}

// pick returns a random stream the server knows that ok accepts, or nil.
func (p *peer) pick(next func() int, ok func(*peerStream) bool) (uint32, *peerStream) {
	ids := make([]uint32, 0, len(p.streams))
	for id, s := range p.streams {
		if ok(s) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	slices.Sort(ids)
	id := ids[next()%len(ids)]
	return id, p.streams[id]
}

func (p *peer) sendSettings(m *machine, now time.Time, next func() int, upTo func(int) int) {
	var s []wiredin.H2Setting
	if next()%2 == 0 {
		v := int64(upTo(200000))
		delta := v - p.initial
		for _, st := range p.streams {
			st.send += delta
		}
		p.initial = v
		s = append(s, wiredin.H2Setting{ID: wiredin.SettingInitialWindowSize, Value: uint32(v)})
	}
	if next()%2 == 0 {
		p.maxFrame = _defaultMaxFrame + upTo(30000)
		s = append(s, wiredin.H2Setting{
			ID: wiredin.SettingMaxFrameSize, Value: uint32(p.maxFrame),
		})
	}
	if next()%2 == 0 {
		p.limit = 1 + next()%8
		s = append(s, wiredin.H2Setting{
			ID: wiredin.SettingMaxConcurrentStreams, Value: uint32(p.limit),
		})
	} else if !p.settingsIn {
		p.limit = 1 << 30
	}
	if next()%4 == 0 {
		s = append(s, wiredin.H2Setting{
			ID: wiredin.SettingHeaderTableSize, Value: uint32(upTo(8192)),
		})
	}
	p.settingsIn = true
	m.onFrame(now, inSettings{settings: s})
}

func (p *peer) sendWindowUpdate(m *machine, now time.Time, next func() int, upTo func(int) int) {
	if next()%2 == 0 {
		inc := int64(1 + upTo(70000))
		inc = min(inc, _maxWindow-p.connSend)
		if inc > 0 {
			p.connSend += inc
			m.onFrame(now, inWindowUpdate{increment: uint32(inc)})
		}
		return
	}
	id, s := p.pick(next, func(s *peerStream) bool { return s.active() && !s.clientEnded })
	if s == nil {
		return
	}
	inc := min(int64(1+upTo(70000)), _maxWindow-s.send)
	if inc > 0 {
		s.send += inc
		m.onFrame(now, inWindowUpdate{id: id, increment: uint32(inc)})
	}
}

func (p *peer) sendData(m *machine, now time.Time, next func() int, upTo func(int) int) {
	id, s := p.pick(next, func(s *peerStream) bool {
		return s.active() && s.headSent && !s.serverEnded
	})
	if s == nil {
		return
	}
	length := min(int64(upTo(20000)), p.connRecv, s.recv)
	pad := min(int64(next()%2*upTo(255)), length)
	end := next()%4 == 0
	p.connRecv -= length
	s.recv -= length
	s.unread += length - pad
	s.serverEnded = end
	m.onFrame(now, inData{
		id: id, data: make([]byte, length-pad), length: uint32(length), end: end,
	})
}

// check applies the client's writes to the server's view.
func (p *peer) check(writes [][]byte) {
	t := p.t
	for _, w := range writes {
		if p.ended {
			t.Errorf("write %x after the connection ended", w)
		}
		if len(w) >= len(_clientPreface) && string(w[:len(_clientPreface)]) == _clientPreface {
			w = w[len(_clientPreface):]
		}
		frames, err := readFrames(w)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range frames {
			p.checkFrame(f)
		}
	}
}

func (p *peer) checkFrame(f frame) {
	t := p.t
	if p.blockID != 0 && f.typ != frameContinuation {
		t.Errorf("frame type %d inside stream %d's header block", f.typ, p.blockID)
	}
	if (f.typ == frameData || f.typ == frameHeaders || f.typ == frameContinuation) &&
		len(f.payload) > p.maxFrame {
		t.Errorf("frame type %d of %d bytes above %d", f.typ, len(f.payload), p.maxFrame)
	}
	switch f.typ {
	case frameHeaders:
		p.checkHeaders(f)
	case frameContinuation:
		if f.id != p.blockID {
			t.Errorf("CONTINUATION on %d inside stream %d's block", f.id, p.blockID)
		}
		if f.flags&flagEndHeaders != 0 {
			p.blockID = 0
		}
	case frameData:
		s := p.streams[f.id]
		switch {
		case s == nil:
			t.Errorf("DATA on stream %d before its HEADERS", f.id)
			return
		case s.clientEnded || s.reset:
			t.Errorf("DATA on stream %d after it ended", f.id)
		}
		n := int64(len(f.payload))
		p.connSend -= n
		s.send -= n
		// An empty frame takes no window, so it may go out while a window is negative.
		if n > 0 && (p.connSend < 0 || s.send < 0) {
			t.Errorf("DATA of %d on stream %d leaves windows %d and %d",
				n, f.id, p.connSend, s.send)
		}
		s.clientEnded = f.flags&flagEndStream != 0
	case frameWindowUpdate:
		inc := int64(binary.BigEndian.Uint32(f.payload))
		if inc <= 0 {
			t.Errorf("WINDOW_UPDATE of %d", inc)
		}
		if f.id == 0 {
			p.connRecv += inc
			if p.connRecv > _maxWindow {
				t.Errorf("connection window grown to %d", p.connRecv)
			}
		} else if s := p.streams[f.id]; s != nil {
			if s.recv += inc; s.recv > _maxWindow {
				t.Errorf("stream %d window grown to %d", f.id, s.recv)
			}
		}
	case frameRSTStream:
		s := p.streams[f.id]
		if s == nil {
			t.Errorf("RST_STREAM on idle stream %d", f.id)
			return
		}
		s.reset = true
	case framePing:
		if f.flags&flagAck == 0 {
			var b [8]byte
			copy(b[:], f.payload)
			p.ping = &b
		}
	case frameGoAway:
		p.ended = true
	}
}

func (p *peer) checkHeaders(f frame) {
	t := p.t
	switch {
	case f.id%2 == 0 || f.id < max(p.stack.FirstStreamID, 1):
		t.Errorf("HEADERS on stream %d", f.id)
	case f.id <= p.lastID:
		t.Errorf("HEADERS on stream %d after %d", f.id, p.lastID)
	case p.stack.Start == wiredin.StartAfterSettings && !p.settingsIn:
		t.Errorf("HEADERS on stream %d before the server's SETTINGS", f.id)
	}
	active := 0
	for _, s := range p.streams {
		if s.active() {
			active++
		}
	}
	if active >= p.limit {
		t.Errorf("HEADERS on stream %d with %d streams open, limit %d", f.id, active, p.limit)
	}
	p.lastID = f.id
	p.streams[f.id] = &peerStream{
		send:        p.initial,
		recv:        p.ownInitial,
		clientEnded: f.flags&flagEndStream != 0,
	}
	if f.flags&flagEndHeaders == 0 {
		p.blockID = f.id
	}
}

// checkDelivery fails a stream error against a server that keeps every rule, and any
// delivery for a stream after its last.
func (p *peer) checkDelivery(d delivery, terminal map[uint32]bool) {
	t := p.t
	var id uint32
	switch d := d.(type) {
	case gotHead:
		id = d.id
	case gotData:
		id = d.id
	case gotTrailer:
		id = d.id
	case sendCredit:
		return
	case streamClosed:
		id = d.id
		defer func() { terminal[id] = true }()
	case streamFailed:
		id = d.id
		var se *wire.StreamError
		if errors.As(d.err, &se) && !se.Remote {
			t.Errorf("stream error against a server that keeps every rule: %v", se)
		}
		defer func() { terminal[id] = true }()
	}
	if terminal[id] {
		t.Errorf("%#v after stream %d ended", d, id)
	}
}
