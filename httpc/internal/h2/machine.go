// Package h2 sends requests over HTTP/2 connections as a profile's client does.
package h2

import (
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/hpackenc"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	_defaultWindow   = 65535 // RFC 9113 6.9.2
	_maxWindow       = 1<<31 - 1
	_maxStreamID     = 1<<31 - 1
	_defaultMaxFrame = 1 << 14
	_maxFrameSize    = 1<<24 - 1
	// _defaultMaxStreams is the server's stream limit until its SETTINGS arrive, as .NET,
	// Chrome and x/net assume.
	_defaultMaxStreams = 100
	// _raiseDelay is how soon after a request StreamWindowSize's WINDOW_UPDATEs go out when
	// the server sends nothing. curl took 0.15 ms.
	_raiseDelay = 500 * time.Microsecond
	// _startGrace is how long StartSoon waits for the server's SETTINGS. Chrome took 0.7 ms.
	_startGrace = time.Millisecond
	// _dataBuffer is the write buffer DataBuffered fills, .NET's.
	_dataBuffer = 32 << 10
)

var (
	// errClosed is why streams fail when the client closes the connection.
	errClosed = errors.New("h2: connection closed")
	// errIdle is why the connection ended when it sat idle for the idle timeout.
	errIdle         = errors.New("h2: connection idle")
	errNoStreamIDs  = errors.New("h2: no stream ids left")
	errStreamClosed = errors.New("h2: stream closed")
	// errPingTimeout is why the connection ended when an idle PING went unanswered.
	errPingTimeout = errors.New("h2: PING timed out")
)

// phase is where the connection is in its life.
type phase int

const (
	phasePreface  phase = iota + 1 // the server's SETTINGS have not arrived
	phaseReady                     // streams open as requests come
	phaseDraining                  // the server's GOAWAY arrived: no new streams
	phaseClosed                    // ended reports why; every input is ignored
)

// sendState is how far a stream's request has gone out.
type sendState int

const (
	sendHeld sendState = iota + 1 // its HEADERS wait for the server's SETTINGS or a slot
	sendBody                      // HEADERS sent; the body may follow
	sendDone                      // END_STREAM sent
)

// recvState is how far a stream's response has come in.
type recvState int

const (
	recvHead recvState = iota + 1 // waiting for the final response head
	recvBody                      // the head arrived; body or trailer may follow
	recvDone                      // END_STREAM arrived
)

// stream is one stream's protocol state. It leaves the machine once both sides are done,
// or on a reset either way. Windows are int64, since a SETTINGS change can take a send
// window below zero.
type stream struct {
	send sendState
	recv recvState

	sendWindow int64
	recvWindow int64 // the window we advertise, which FlowPolicy.Growth raises
	recvAvail  int64 // what the server may still send
	unacked    int64 // consumed but not yet returned in a WINDOW_UPDATE
	lastUpdate time.Time
}

// heldHeaders is a stream whose HEADERS wait to go out. The block is encoded when they
// do, so the HPACK state follows wire order.
type heldHeaders struct {
	id     uint32
	fields []wiredin.HeaderField
	end    bool
	prio   *wiredin.H2Priority // the request's own, or nil
}

// probe is the RTT probe of H2Stack.Ping.
type probe struct {
	burst    int   // PINGs still to send on arrival without waiting out the interval
	count    int64 // the last count-down payload
	payload  [8]byte
	inFlight bool
	sentAt   time.Time
	minRTT   time.Duration
}

// machine is one HTTP/2 connection's protocol state. It does no I/O and reads no clock:
// every input carries its time, so tests drive it frame by frame.
//
// After each input the loop takes flush's socket writes and deliveries' stream events,
// and ends the connection once ended is non-nil.
type machine struct {
	stack       wiredin.H2Stack
	idleTimeout time.Duration
	enc         *hpackenc.Encoder

	out  []byte
	cuts []int // where each socket write in out ends
	// holdFirst keeps the preface's write open for the first HEADERS (RequestWithPreface).
	holdFirst bool
	// lazyEnd is where the last frame in out that waits for more ends (HeadersWithBody,
	// DataBuffered). While nothing follows it, its write stays open.
	lazyEnd int
	// whole has the frames that follow leave in one socket write; push ends it.
	whole  bool
	events []delivery

	phase   phase
	reason  error             // why the connection ended
	lingers bool              // GoAwayPolicy.ErrorLinger applies to that error
	woke    bool              // a frame of this read told a request something, as wakes says
	goAway  *wire.GoAwayError // the server's last GOAWAY
	streams map[uint32]*stream
	held    []heldHeaders // in open order
	nextID  uint32
	// idleSince is when the last stream left; the connection ends idleTimeout later, or
	// never under 0.
	idleSince time.Time
	// startAt is when the first request goes out without the server's SETTINGS (StartSoon).
	startAt time.Time
	// lastRead is when the last frame arrived; idlePinged is set once a PING of H2Idle's went
	// out since.
	lastRead     time.Time
	idlePinged   bool
	pingedAt     time.Time // when that PING went out
	requestPings uint64    // the last RequestPing's payload
	// h1Required is set once a stream was reset with HTTP_1_1_REQUIRED, and answered once one
	// got a response, for H2Idle.H1Required.
	h1Required bool
	answered   bool
	h1Pings    uint64 // how many PINGs that sent
	unanswered int    // and how many since the last answer

	peerWindow     int64 // the server's SETTINGS_INITIAL_WINDOW_SIZE
	peerMaxFrame   uint32
	peerMaxStreams uint32
	peerConnect    bool // SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441)

	sendWindow    int64 // the connection's
	recvAvail     int64 // what the server may still send on the connection
	recvUnacked   int64
	recvUpdated   time.Time // when the last WINDOW_UPDATE for the connection went out
	recvThreshold int64
	ownWindow     int64 // our SETTINGS_INITIAL_WINDOW_SIZE
	divisor       int64
	// settingsAcked is set once the server acknowledged our SETTINGS.
	settingsAcked bool
	// opened is the streams whose HEADERS are in the current socket write, and toRaise those
	// whose write ended, whose windows go up to StreamWindowSize at raiseAt or the next frame.
	opened       []uint32
	toRaise      []uint32
	raiseAt      time.Time
	pushDisabled bool
	ping         probe

	fields []wiredin.HeaderField // scratch for open
	block  []byte                // scratch for HEADERS
}

// newMachine returns a machine for a connection whose TLS handshake just finished, with
// the preface, SETTINGS, connection WINDOW_UPDATE and PRIORITY frames queued as one write.
// s must be valid (wiredin.HTTPStack.Validate).
func newMachine(s wiredin.H2Stack, idleTimeout time.Duration, now time.Time) *machine {
	connWindow := _defaultWindow + int64(s.ConnWindowIncrement)
	m := &machine{
		stack:          s,
		idleTimeout:    idleTimeout,
		enc:            hpackenc.New(s.HPACK),
		holdFirst:      s.Writes.RequestWithPreface,
		phase:          phasePreface,
		streams:        make(map[uint32]*stream, _defaultMaxStreams),
		nextID:         max(s.FirstStreamID, 1),
		idleSince:      now,
		lastRead:       now,
		peerWindow:     _defaultWindow,
		peerMaxFrame:   _defaultMaxFrame,
		peerMaxStreams: _defaultMaxStreams,
		sendWindow:     _defaultWindow,
		recvAvail:      connWindow,
		recvUpdated:    now,
		ownWindow:      _defaultWindow,
		divisor:        2,
	}
	if s.Flow.UpdateDivisor > 0 {
		m.divisor = int64(s.Flow.UpdateDivisor)
	}
	m.recvThreshold = connWindow / m.divisor
	for _, st := range s.Settings {
		switch st.ID {
		case wiredin.SettingInitialWindowSize:
			m.ownWindow = int64(st.Value)
		case wiredin.SettingEnablePush:
			m.pushDisabled = st.Value == 0
		}
	}
	if s.Ping != nil {
		m.ping.burst = s.Ping.Burst
	}
	if s.Start == wiredin.StartSoon {
		m.startAt = now.Add(_startGrace)
	}

	m.out = append(m.out, _clientPreface...)
	m.out = appendSettings(m.out, s.Settings)
	if s.ConnWindowIncrement > 0 {
		m.out = appendWindowUpdate(m.out, 0, s.ConnWindowIncrement)
	}
	for _, p := range s.PriorityFrames {
		m.out = appendPriority(m.out, p.StreamID, p.Priority)
	}
	m.cut()
	return m
}

// flush returns the socket writes queued since the last flush, in order. They alias no
// memory the machine keeps.
func (m *machine) flush() [][]byte {
	if len(m.cuts) == 0 {
		return nil
	}
	writes := make([][]byte, 0, len(m.cuts))
	start := 0
	for _, c := range m.cuts {
		writes = append(writes, m.out[start:c:c])
		start = c
	}
	m.out = append([]byte(nil), m.out[start:]...)
	m.lazyEnd = max(0, m.lazyEnd-start)
	m.cuts = m.cuts[:0]
	return writes
}

// deliveries returns what streams learned since the last call, in order.
func (m *machine) deliveries() []delivery {
	d := m.events
	m.events = nil
	return d
}

// ended returns why the connection ended, or nil while it runs: a *wire.ConnError, the
// server's *wire.GoAwayError once it drained, errIdle, errClosed, or abort's error.
func (m *machine) ended() error { return m.reason }

// accepting reports whether open can start a stream now or queue one.
func (m *machine) accepting() bool {
	return (m.phase == phasePreface || m.phase == phaseReady) && m.nextID <= _maxStreamID
}

// maxStreams returns the server's SETTINGS_MAX_CONCURRENT_STREAMS as last seen.
func (m *machine) maxStreams() uint32 { return m.peerMaxStreams }

// deadline returns when tick next has something to do, or the zero time for never.
func (m *machine) deadline() time.Time {
	var first time.Time
	for _, d := range []time.Time{
		m.raiseAt, m.heldUntil(), m.closeAt(), m.pingAt(), m.pingTimeoutAt(),
		m.h1PingAt(),
	} {
		if first.IsZero() || !d.IsZero() && d.Before(first) {
			first = d
		}
	}
	return first
}

// heldUntil returns when tick sends the requests that wait under StartSoon, or the zero time
// for never.
func (m *machine) heldUntil() time.Time {
	if m.phase != phasePreface || len(m.held) == 0 {
		return time.Time{}
	}
	return m.startAt
}

// closeAt returns when tick ends an idle connection, or the zero time while a stream is
// open, once the connection has ended, or under an idle timeout of 0.
func (m *machine) closeAt() time.Time {
	if m.idleTimeout == 0 || m.phase == phaseClosed || len(m.streams) > 0 ||
		m.h1PingInterval() > 0 {
		return time.Time{}
	}
	return m.idleSince.Add(m.idleTimeout)
}

// pingAt returns when tick sends H2Idle.Ping's PING, or the zero time for never.
func (m *machine) pingAt() time.Time {
	idle := m.stack.Idle
	if idle == nil || idle.Ping == 0 || m.idlePinged || m.phase != phaseReady {
		return time.Time{}
	}
	return m.lastRead.Add(idle.Ping)
}

// pingTimeoutAt returns when tick gives up on H2Idle's PING, or the zero time for
// never.
func (m *machine) pingTimeoutAt() time.Time {
	if !m.idlePinged || m.stack.Idle.PingTimeout == 0 || m.phase == phaseClosed {
		return time.Time{}
	}
	return m.pingedAt.Add(m.stack.Idle.PingTimeout)
}

// h1PingInterval returns how far apart H2Idle.H1Required's PINGs are, or 0 while they do not
// apply.
func (m *machine) h1PingInterval() time.Duration {
	switch idle := m.stack.Idle; {
	case idle == nil || idle.H1Required == nil || !m.h1Required:
		return 0
	case m.answered:
		return idle.H1Required.Used
	default:
		return idle.H1Required.Unused
	}
}

// h1PingAt returns when tick sends the next of those PINGs, or the zero time for never.
func (m *machine) h1PingAt() time.Time {
	every := m.h1PingInterval()
	if every == 0 || m.phase != phaseReady || len(m.streams) > 0 {
		return time.Time{}
	}
	if limit := m.stack.Idle.H1Required.MaxUnanswered; limit > 0 && m.unanswered >= limit {
		return time.Time{}
	}
	last := m.idleSince
	if m.h1Pings > 0 && m.pingedAt.After(last) {
		last = m.pingedAt
	}
	return last.Add(every)
}

// tick raises new streams' windows, sends the requests StartSoon held and the idle PING once
// they are due, and ends the connection once a PING went unanswered for its timeout, or once
// it has been idle for the idle timeout, with a GOAWAY when the stack's OnClose says so. The
// caller makes sure no stream is about to open when closeAt passed.
func (m *machine) tick(now time.Time) {
	if !m.raiseAt.IsZero() && !now.Before(m.raiseAt) {
		m.raiseWindows()
	}
	if d := m.heldUntil(); !d.IsZero() && !now.Before(d) {
		m.startAt = time.Time{}
	}
	if d := m.pingTimeoutAt(); !d.IsZero() && !now.Before(d) {
		m.breakOff(inConnError{cause: wiredin.CausePingTimeout, code: wire.ErrCodeInternal})
		m.finish(errPingTimeout)
	}
	if d := m.pingAt(); !d.IsZero() && !now.Before(d) {
		m.out = appendPing(m.out, false, [8]byte{})
		m.idlePinged, m.pingedAt = true, now
	}
	if d := m.h1PingAt(); !d.IsZero() && !now.Before(d) {
		var payload [8]byte
		binary.LittleEndian.PutUint64(payload[:], m.h1Pings)
		m.out = appendPing(m.out, false, payload)
		m.h1Pings++
		m.unanswered++
		m.pingedAt = now
	}
	if d := m.closeAt(); !d.IsZero() && !now.Before(d) {
		m.closeWith(errIdle)
	}
	m.after(now)
}

// close ends the connection on the client's behalf, with a GOAWAY when the stack's OnClose
// says so. Every stream left fails with errClosed.
func (m *machine) close(now time.Time) {
	if m.phase == phaseClosed {
		return
	}
	m.closeWith(errClosed)
	m.after(now)
}

// abort ends the connection after the socket failed: it writes nothing more, and every
// stream left fails with err.
func (m *machine) abort(now time.Time, err error) {
	if m.phase == phaseClosed {
		return
	}
	m.finish(err)
	m.after(now)
}

// hangup ends the connection after the server closed its side, with a GOAWAY when the stack's
// OnHangup says so. Every stream left fails with err.
func (m *machine) hangup(now time.Time, err error) {
	if m.phase == phaseClosed {
		return
	}
	switch g := m.stack.GoAway; {
	case !g.OnHangup:
	case g.OnClose == wiredin.CloseGoAwayAlways:
		m.out = appendGoAway(m.out, wire.ErrCodeNo, g.CloseDebug)
	default:
		m.goAwayOnce(wire.ErrCodeNo, g.CloseDebug)
	}
	m.finish(err)
	m.after(now)
}

// open starts a stream for req, whose HEADERS go out now, or once the server's SETTINGS
// arrive (StartAfterSettings) or a slot under its stream limit frees. Ids follow the order
// of open calls. A request with a body leaves the stream open for send.
//
// Draining, the error is the server's *wire.GoAwayError: the request never went out.
func (m *machine) open(now time.Time, req *wire.Request) (uint32, error) {
	switch {
	case m.phase == phaseClosed:
		return 0, m.reason
	case m.phase == phaseDraining:
		return 0, m.goAway
	case m.nextID > _maxStreamID:
		return 0, errNoStreamIDs
	}
	id := m.nextID
	m.nextID += 2
	end := req.Body == nil || m.stack.EmptyBodyInHeaders && req.ContentLength == 0
	var prio *wiredin.H2Priority
	if req.Tunnel != nil {
		end, prio = false, req.Tunnel.Priority
	}
	m.fields = m.appendFields(m.fields[:0], req)
	start := len(m.held) == 0 && m.canStart()
	s := &stream{
		send:       sendHeld,
		recv:       recvHead,
		recvWindow: m.ownWindow,
		recvAvail:  m.ownWindow,
		lastUpdate: now,
	}
	m.streams[id] = s
	if start {
		m.writeHeaders(id, s, m.fields, end, prio)
	} else {
		m.held = append(m.held, heldHeaders{
			id: id, fields: slices.Clone(m.fields), end: end, prio: prio,
		})
	}
	m.after(now)
	m.requestPing(now)
	return id, nil
}

// requestPing sends H2Idle.RequestPing's PING when the connection has read nothing for that
// long. Chrome's followed the request's HEADERS (port 8478).
func (m *machine) requestPing(now time.Time) {
	idle := m.stack.Idle
	if idle == nil || idle.RequestPing == 0 || m.idlePinged ||
		now.Sub(m.lastRead) <= idle.RequestPing {
		return
	}
	m.requestPings++
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], m.requestPings)
	m.out = appendPing(m.out, false, payload)
	m.idlePinged, m.pingedAt = true, now
	m.cut()
}

// openAlone is open for a request whose body waits for the server's 100 (Continue), so its
// HEADERS wait for nothing.
func (m *machine) openAlone(now time.Time, req *wire.Request) (uint32, error) {
	id, err := m.open(now, req)
	m.push()
	return id, err
}

// openSlow is open for a request whose body is not ready, under DataFilled. Its HEADERS wait
// for the body or another write, but the preface does not wait for them, and OkHttp's
// SETTINGS ACK, when the server's SETTINGS are in already, is such a write.
func (m *machine) openSlow(now time.Time, req *wire.Request) (uint32, error) {
	acked := m.holdFirst && m.phase != phasePreface
	if m.holdFirst {
		m.holdFirst = false
		m.cut()
	}
	id, err := m.open(now, req)
	if acked {
		m.lazyEnd = 0
		m.cut()
	}
	return id, err
}

// send writes as much of p as the connection's and the stream's send windows allow, as
// DATA frames no larger than the server's max frame size. It returns how much of p that
// was, and done once END_STREAM went out too. Once all of p went out and end is set,
// END_STREAM goes on the last frame, or with EndStreamAlone on an empty DATA frame after
// it. An empty p with end is that empty frame either way. 0 without done or an error
// means waiting for a sendCredit, which a stream whose HEADERS are held also gets once
// they go out. Under DataBuffered the frames of a send that ends nothing wait for more, and
// so do HEADERS whose first send the windows refuse, as .NET's do (port 8491). Otherwise such
// HEADERS go, since a server may open a stream's window only once it sees the stream.
func (m *machine) send(now time.Time, id uint32, p []byte, end bool) (n int, done bool, err error) {
	if m.phase == phaseClosed {
		return 0, false, m.reason
	}
	s := m.streams[id]
	switch {
	case s == nil || s.send == sendDone:
		return 0, false, errStreamClosed
	case s.send == sendHeld:
		return 0, false, nil
	}
	n = int(max(0, min(int64(len(p)), m.sendWindow, s.sendWindow)))
	buffered := m.stack.Writes.Data == wiredin.DataBuffered
	if n == 0 && (len(p) > 0 || !end) {
		if !buffered {
			m.lazyEnd = 0
		}
		m.after(now)
		return 0, false, nil
	}
	m.sendWindow -= int64(n)
	s.sendWindow -= int64(n)
	last := end && n == len(p)
	alone := last && n > 0 && m.stack.EndStreamAlone
	for rest := p[:n]; ; {
		k := min(len(rest), int(m.peerMaxFrame))
		if buffered && m.waiting()+_frameHeaderLen+k >= _dataBuffer {
			m.lazyEnd = 0
			m.cut()
		}
		m.out = appendData(m.out, id, last && !alone && k == len(rest), rest[:k])
		if rest = rest[k:]; len(rest) == 0 {
			break
		}
	}
	if alone {
		m.out = appendData(m.out, id, true, nil)
	}
	if buffered && !last && m.sendWindow > 0 && s.sendWindow > 0 {
		m.lazyEnd = len(m.out)
	}
	if last {
		s.send = sendDone
		m.closeIfDone(now, id, s)
	}
	m.after(now)
	return n, last, nil
}

// consumed returns n bytes of stream id's response body, read or discarded by the body,
// to the server's windows: a WINDOW_UPDATE goes out for the connection, and for a stream
// whose END_STREAM has not arrived, once 1/UpdateDivisor of a window is consumed, or
// StreamUpdate octets of a stream's.
func (m *machine) consumed(now time.Time, id uint32, n int) {
	if m.phase == phaseClosed || n <= 0 {
		return
	}
	m.consume(now, id, int64(n))
	m.after(now)
}

// reset ends stream id with RST_STREAM(code), or silently when its HEADERS never went out.
func (m *machine) reset(now time.Time, id uint32, code wire.ErrCode) {
	s := m.streams[id]
	if m.phase == phaseClosed || s == nil {
		return
	}
	if s.send != sendHeld {
		m.out = appendRSTStream(m.out, id, code)
	}
	m.remove(now, id)
	m.emit(streamClosed{id: id})
	m.after(now)
}

// serverEnded reports whether the server ended its half of stream id.
func (m *machine) serverEnded(id uint32) bool {
	s := m.streams[id]
	return s != nil && s.recv == recvDone
}

// forget ends stream id with no frame, where the server ended its half and the client leaves
// its own open.
func (m *machine) forget(now time.Time, id uint32) {
	if m.phase == phaseClosed || m.streams[id] == nil {
		return
	}
	m.remove(now, id)
	m.emit(streamClosed{id: id})
	m.after(now)
}

// push ends the current socket write even where its last frame would wait for more.
func (m *machine) push() {
	m.lazyEnd, m.whole = 0, false
	m.cut()
}

// onFrame applies one frame from the server.
func (m *machine) onFrame(now time.Time, in inbound) {
	if m.phase == phaseClosed {
		return
	}
	m.lastRead, m.idlePinged = now, false
	if m.phase == phasePreface && !startsConn(in) && !m.ignores(wiredin.CausePreface) {
		// curl raises its windows as it first reads the socket, before it parses a frame.
		m.raiseWindows()
		m.cut()
		m.connError(inConnError{
			cause:  wiredin.CausePreface,
			code:   wire.ErrCodeProtocol,
			reason: "the server's first frame is not SETTINGS",
		})
		m.after(now)
		return
	}
	m.woke = m.woke || m.wakes(in)
	switch in := in.(type) {
	case inSettings:
		m.onSettings(in)
	case inHeaders:
		m.probe(now)
		m.onHeaders(now, in)
	case inData:
		if len(in.data) > 0 {
			m.probe(now)
		}
		m.onData(now, in)
	case inWindowUpdate:
		m.onWindowUpdate(now, in)
	case inPing:
		m.onPing(now, in)
	case inRSTStream:
		if m.live(in.id) != nil {
			m.h1Required = m.h1Required || in.code == wire.ErrCodeHTTP11Required
			m.remove(now, in.id)
			m.emit(streamFailed{
				id:  in.id,
				err: &wire.StreamError{StreamID: in.id, Code: in.code, Remote: true},
			})
		}
	case inGoAway:
		m.onGoAway(now, in)
	case inPushPromise:
		if m.pushDisabled {
			m.connError(inConnError{
				cause:  wiredin.CausePush,
				code:   wire.ErrCodeProtocol,
				reason: "PUSH_PROMISE after SETTINGS_ENABLE_PUSH=0",
				stream: in.id,
			})
			break
		}
		m.out = appendRSTStream(m.out, in.promised, wire.ErrCodeCancel)
	case inStreamError:
		m.onStreamError(now, in)
	case inConnError:
		if in.inHeaders {
			m.probe(now)
		}
		m.connError(in)
	}
	m.raiseWindows()
	m.after(now)
}

// startsConn reports whether in may come first: the server's SETTINGS, or the reader's
// report of a connection error, which stands for itself.
func startsConn(in inbound) bool {
	switch in := in.(type) {
	case inSettings:
		return !in.ack
	case inConnError:
		return true
	}
	return false
}

func (m *machine) onSettings(in inSettings) {
	if in.ack {
		m.raiseWindows() // before the ACK counts, since curl raises before it parses
		m.settingsAcked = true
		return
	}
	limited := false
	for _, s := range in.settings {
		switch s.ID {
		case wiredin.SettingHeaderTableSize:
			m.enc.SetMaxDynamicTableSize(s.Value)
		case wiredin.SettingEnablePush:
			if s.Value > 0 && !m.onEnablePush(s.Value) {
				return
			}
		case wiredin.SettingInitialWindowSize:
			if !m.setPeerWindow(int64(s.Value)) {
				return
			}
		case wiredin.SettingMaxFrameSize:
			if s.Value >= _defaultMaxFrame && s.Value <= _maxFrameSize {
				m.peerMaxFrame = s.Value
			} else if !m.ignores(wiredin.CauseFrameSizeSetting) {
				m.connError(inConnError{
					cause:  wiredin.CauseFrameSizeSetting,
					code:   wire.ErrCodeProtocol,
					reason: "SETTINGS_MAX_FRAME_SIZE out of range",
				})
				return
			}
		case wiredin.SettingMaxConcurrentStreams:
			m.peerMaxStreams = s.Value
			limited = true
		case wiredin.SettingEnableConnectProtocol:
			m.peerConnect = s.Value == 1
		}
	}
	if m.phase == phasePreface {
		// A server that sets no limit in its first SETTINGS has none (RFC 9113 6.5.2).
		if !limited {
			m.peerMaxStreams = math.MaxUint32
		}
		m.phase = phaseReady
	}
	m.out = appendSettingsAck(m.out)
	m.emit(sendCredit{})
}

// onEnablePush answers a server's SETTINGS_ENABLE_PUSH other than 0, and reports false after
// a connection error.
func (m *machine) onEnablePush(v uint32) bool {
	cause := wiredin.CausePushEnabled
	if v > 1 {
		cause = wiredin.CausePushSetting
	}
	if m.ignores(cause) {
		return true
	}
	m.connError(inConnError{
		cause: cause, code: wire.ErrCodeProtocol, reason: "SETTINGS_ENABLE_PUSH from a server",
	})
	return false
}

// setPeerWindow applies the server's SETTINGS_INITIAL_WINDOW_SIZE to every stream whose
// HEADERS went out (RFC 9113 6.9.2), and reports false after a connection error.
func (m *machine) setPeerWindow(v int64) bool {
	if v > _maxWindow {
		if m.ignores(wiredin.CauseWindowSetting) {
			return true
		}
		m.connError(inConnError{
			cause:  wiredin.CauseWindowSetting,
			code:   wire.ErrCodeFlowControl,
			reason: "SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1",
		})
		return false
	}
	delta := v - m.peerWindow
	for _, s := range m.streams {
		if s.send == sendHeld {
			continue
		}
		if s.sendWindow += delta; s.sendWindow > _maxWindow &&
			!m.ignores(wiredin.CauseStreamWindow) {
			m.connError(inConnError{
				cause:  wiredin.CauseStreamWindow,
				code:   wire.ErrCodeFlowControl,
				reason: "SETTINGS grow a stream window past 2^31-1",
				delta:  delta,
				window: s.sendWindow - delta,
			})
			return false
		}
	}
	m.peerWindow = v
	return true
}

func (m *machine) onHeaders(now time.Time, in inHeaders) {
	s := m.live(in.id)
	if s == nil {
		return
	}
	pseudo, regular, ok := splitPseudo(in.fields)
	switch s.recv {
	case recvHead:
		status, valid := responseStatus(pseudo)
		switch {
		case !ok || !valid || status < 200 && in.end:
			m.streamError(now, in.id, wire.ErrCodeProtocol)
			return
		case status < 200: // informational: the final head is still to come
			if status == 100 {
				m.emit(gotContinue{id: in.id})
			}
			return
		}
		m.answered = true
		s.recv = recvBody
		if in.end {
			s.recv = recvDone
		}
		m.emit(gotHead{id: in.id, status: status, header: regular, end: in.end})
	case recvBody:
		if !ok || len(pseudo) > 0 || !in.end {
			m.streamError(now, in.id, wire.ErrCodeProtocol)
			return
		}
		s.recv = recvDone
		m.emit(gotTrailer{id: in.id, trailer: regular})
	case recvDone:
		return
	}
	m.closeIfDone(now, in.id, s)
}

// splitPseudo splits fields into the leading pseudo-fields and the regular ones, and
// reports false when a pseudo-field follows a regular one (RFC 9113 8.3).
func splitPseudo(fields []wiredin.HeaderField) (pseudo, regular []wiredin.HeaderField, ok bool) {
	n := 0
	for n < len(fields) && strings.HasPrefix(fields[n].Name, ":") {
		n++
	}
	for _, f := range fields[n:] {
		if strings.HasPrefix(f.Name, ":") {
			return nil, nil, false
		}
	}
	return fields[:n], fields[n:], true
}

// responseStatus returns the :status of a response head, which must be its only
// pseudo-field and three digits.
func responseStatus(pseudo []wiredin.HeaderField) (int, bool) {
	if len(pseudo) != 1 || pseudo[0].Name != ":status" || len(pseudo[0].Value) != 3 {
		return 0, false
	}
	status, err := strconv.Atoi(pseudo[0].Value)
	return status, err == nil && status >= 100
}

func (m *machine) onData(now time.Time, in inData) {
	length := max(int64(in.length), int64(len(in.data)))
	if m.recvAvail -= length; m.recvAvail < 0 && !m.ignores(wiredin.CauseConnData) {
		m.connError(inConnError{
			cause:  wiredin.CauseConnData,
			code:   wire.ErrCodeFlowControl,
			reason: "DATA beyond the connection window",
			delta:  length,
			window: m.recvAvail + length,
		})
		return
	}
	s := m.live(in.id)
	switch {
	case s == nil || s.recv == recvDone:
		m.consume(now, 0, length)
		return
	case s.recv == recvHead:
		m.streamError(now, in.id, wire.ErrCodeProtocol)
		m.consume(now, 0, length)
		return
	}
	if s.recvAvail -= length; s.recvAvail < 0 {
		m.streamError(now, in.id, wire.ErrCodeFlowControl)
		m.consume(now, 0, length)
		return
	}
	if in.end {
		s.recv = recvDone
	}
	if len(in.data) > 0 || in.end {
		m.emit(gotData{id: in.id, data: in.data, end: in.end})
	}
	// Padding is never read, so it returns to the windows now.
	m.consume(now, in.id, length-int64(len(in.data)))
	m.closeIfDone(now, in.id, s)
}

// consume returns n bytes to the connection's window, and to stream id's unless it is gone
// or its END_STREAM arrived.
func (m *machine) consume(now time.Time, id uint32, n int64) {
	if n <= 0 {
		return
	}
	if m.recvUnacked += n; m.recvUnacked >= m.recvThreshold || m.smallDue(now, m.recvUpdated) {
		m.updateConn(now)
	}
	s := m.live(id)
	if s == nil || s.recv == recvDone {
		return
	}
	threshold := s.recvWindow / m.divisor
	if at := m.stack.Flow.StreamUpdate; at > 0 {
		threshold = int64(at)
	}
	if s.unacked += n; s.unacked < threshold && !m.smallDue(now, s.lastUpdate) {
		return
	}
	increment := s.unacked
	if g := m.stack.Flow.Growth; g != nil && s.recvWindow < int64(g.Max) && m.windowBound(now, s) {
		grown := min(2*s.recvWindow, int64(g.Max))
		increment += grown - s.recvWindow
		s.recvWindow = grown
	}
	m.out = appendWindowUpdate(m.out, id, uint32(increment))
	s.recvAvail += increment
	s.unacked = 0
	s.lastUpdate = now
}

// updateConn returns what was consumed of the connection window to the server.
func (m *machine) updateConn(now time.Time) {
	m.out = appendWindowUpdate(m.out, 0, uint32(m.recvUnacked))
	m.recvAvail += m.recvUnacked
	m.recvUnacked, m.recvUpdated = 0, now
}

// smallDue reports whether FlowPolicy.SmallAfter returns any amount, for a window whose last
// WINDOW_UPDATE went out at updated.
func (m *machine) smallDue(now, updated time.Time) bool {
	after := m.stack.Flow.SmallAfter
	return after > 0 && now.Sub(updated) >= after
}

// windowBound reports whether the stream's window rather than the round trip limits it:
// it delivered more than a window per RTT since its last update, as .NET's
// Http2StreamWindowManager measures.
func (m *machine) windowBound(now time.Time, s *stream) bool {
	rtt := m.ping.minRTT
	elapsed := now.Sub(s.lastUpdate)
	return rtt > 0 && float64(s.unacked)*float64(rtt) > float64(s.recvWindow)*float64(elapsed)
}

func (m *machine) onWindowUpdate(now time.Time, in inWindowUpdate) {
	delta := int64(in.increment)
	if in.id == 0 {
		if m.sendWindow += delta; m.sendWindow > _maxWindow &&
			!m.ignores(wiredin.CauseConnWindow) {
			m.connError(inConnError{
				cause:  wiredin.CauseConnWindow,
				code:   wire.ErrCodeFlowControl,
				reason: "WINDOW_UPDATE grows the connection past 2^31-1",
				delta:  delta,
				window: m.sendWindow - delta,
			})
			return
		}
		m.emit(sendCredit{})
		return
	}
	s := m.live(in.id)
	if s == nil {
		return
	}
	if s.sendWindow += delta; s.sendWindow > _maxWindow {
		switch ruleFor(m.stack.GoAway.Rules, wiredin.CauseStreamWindow).Action {
		case wiredin.RuleFatal, wiredin.RuleCancel:
			m.connError(inConnError{
				cause:  wiredin.CauseStreamWindow,
				code:   wire.ErrCodeFlowControl,
				reason: "WINDOW_UPDATE grows a stream past 2^31-1",
				stream: in.id,
				delta:  delta,
				window: s.sendWindow - delta,
			})
			return
		case wiredin.RuleDefault:
			m.streamError(now, in.id, wire.ErrCodeFlowControl)
			return
		}
	}
	if s.send != sendDone {
		m.emit(sendCredit{id: in.id})
	}
}

func (m *machine) onPing(now time.Time, in inPing) {
	if !in.ack {
		m.out = appendPing(m.out, true, in.data)
		return
	}
	m.unanswered = 0
	p := &m.ping
	if !p.inFlight || in.data != p.payload {
		return
	}
	p.inFlight = false
	if rtt := now.Sub(p.sentAt); p.minRTT == 0 || rtt < p.minRTT {
		p.minRTT = rtt
	}
}

// probe sends the RTT probe's PING when HEADERS or DATA arrive: none may be in flight, and
// past the burst the last must be an interval old. With CarryWindowUpdate the connection
// window consumed so far goes back right before it.
func (m *machine) probe(now time.Time) {
	cfg, p := m.stack.Ping, &m.ping
	switch {
	case cfg == nil || p.inFlight:
		return
	case p.burst > 0:
		p.burst--
	case now.Sub(p.sentAt) < cfg.Interval:
		return
	}
	if cfg.CarryWindowUpdate && m.recvUnacked > 0 {
		m.updateConn(now)
	}
	p.payload = [8]byte{}
	if cfg.Payload == wiredin.PayloadCountDown {
		p.count--
		binary.BigEndian.PutUint64(p.payload[:], uint64(p.count))
	}
	p.inFlight = true
	p.sentAt = now
	m.out = appendPing(m.out, false, p.payload)
}

// onGoAway fails every stream above the server's last stream id: the server never
// processed them, so they may be sent again elsewhere.
func (m *machine) onGoAway(now time.Time, in inGoAway) {
	m.goAway = &wire.GoAwayError{LastStreamID: in.lastID, Code: in.code, Debug: in.debug}
	m.phase = phaseDraining
	for _, id := range m.ids() {
		if id > in.lastID {
			m.remove(now, id)
			m.emit(streamFailed{id: id, err: m.goAway})
		}
	}
}

// onStreamError answers a frame at fault on one stream, as the stack's ErrorRule for it says.
func (m *machine) onStreamError(now time.Time, in inStreamError) {
	rule := ruleFor(m.stack.GoAway.Rules, in.cause)
	fatal := rule.Action == wiredin.RuleFatal || rule.Action == wiredin.RuleCancel
	if fatal && m.live(in.id) != nil {
		m.connError(inConnError{
			cause:  in.cause,
			code:   in.code,
			reason: "a stream error the client ends the connection over",
			stream: in.id,
		})
		return
	}
	if rule.Code != 0 {
		in.code = rule.Code
	}
	m.streamError(now, in.id, in.code)
}

// wakes reports whether in tells a request of the client something it acts on at once: a head,
// the end of its response or a reset.
func (m *machine) wakes(in inbound) bool {
	switch in := in.(type) {
	case inHeaders:
		return m.live(in.id) != nil
	case inData:
		return in.end && m.live(in.id) != nil
	case inRSTStream:
		return m.live(in.id) != nil
	}
	return false
}

// streamError resets a stream whose frames broke a rule.
func (m *machine) streamError(now time.Time, id uint32, code wire.ErrCode) {
	if m.live(id) == nil {
		return
	}
	m.out = appendRSTStream(m.out, id, code)
	m.remove(now, id)
	m.emit(streamFailed{id: id, err: &wire.StreamError{StreamID: id, Code: code}})
}

// ignores reports whether the stack lets cause pass.
func (m *machine) ignores(cause wiredin.ConnErrorCause) bool {
	return ruleFor(m.stack.GoAway.Rules, cause).Action == wiredin.RuleIgnore
}

// connError ends the connection on a broken rule. ErrorGoAwayAndResets writes GOAWAY and
// then RST_STREAM per open stream, both PROTOCOL_ERROR whatever the rule and in a write each,
// as OkHttp flushes them; ErrorGoAway writes GOAWAY with the rule's code. The stack's
// ErrorRule for the cause changes the GOAWAY's code and debug data; the streams' error keeps
// the rule's code. RuleCancel writes RST_STREAM per open stream and then GOAWAY, both NO_ERROR.
func (m *machine) connError(e inConnError) {
	m.breakOff(e)
	m.lingers = m.stack.GoAway.ErrorLinger > 0 && m.streams[e.stream] == nil && !m.woke
	m.finish(&wire.ConnError{Cause: e.cause, Code: e.code, Reason: e.reason})
}

// breakOff writes connError's frames.
func (m *machine) breakOff(e inConnError) {
	goAway := e.code
	if m.stack.GoAway.OnError == wiredin.ErrorGoAwayAndResets {
		goAway = wire.ErrCodeProtocol
	}
	rule := ruleFor(m.stack.GoAway.Rules, e.cause)
	if rule.Action == wiredin.RuleCancel {
		for _, id := range m.ids() {
			if m.streams[id].send != sendHeld {
				m.out = appendRSTStream(m.out, id, wire.ErrCodeNo)
			}
		}
		m.out = appendGoAway(m.out, wire.ErrCodeNo, "")
		return
	}
	if rule.Code != 0 {
		goAway = rule.Code
	}
	debug := strings.NewReplacer(
		"{delta}", strconv.FormatInt(e.delta, 10), "{window}", strconv.FormatInt(e.window, 10),
	).Replace(rule.Debug)
	switch m.stack.GoAway.OnError {
	case wiredin.ErrorGoAwayAndResets:
		m.goAwayOnce(goAway, debug)
		m.cut()
		for _, id := range m.ids() {
			if m.streams[id].send != sendHeld {
				m.out = appendRSTStream(m.out, id, wire.ErrCodeProtocol)
				m.cut()
			}
		}
	case wiredin.ErrorGoAway:
		m.out = appendGoAway(m.out, goAway, debug)
	}
}

// closeWith ends the connection on the client's side.
func (m *machine) closeWith(reason error) {
	switch m.stack.GoAway.OnClose {
	case wiredin.CloseGoAway:
		m.goAwayOnce(wire.ErrCodeNo, m.stack.GoAway.CloseDebug)
	case wiredin.CloseGoAwayAlways:
		m.out = appendGoAway(m.out, wire.ErrCodeNo, m.stack.GoAway.CloseDebug)
	}
	m.finish(reason)
}

// goAwayOnce writes our GOAWAY unless the server's arrived: OkHttp's shutdown counts a
// received GOAWAY as its own and writes none.
func (m *machine) goAwayOnce(code wire.ErrCode, debug string) {
	if m.goAway == nil {
		m.out = appendGoAway(m.out, code, debug)
	}
}

// finish ends the connection: every stream left fails with reason.
func (m *machine) finish(reason error) {
	for _, id := range m.ids() {
		m.emit(streamFailed{id: id, err: reason})
	}
	clear(m.streams)
	m.held = nil
	m.phase = phaseClosed
	m.reason = reason
	m.holdFirst = false
	m.lazyEnd = 0
	m.opened, m.toRaise, m.raiseAt = nil, nil, time.Time{}
}

// after ends an input: its frames become one socket write, held HEADERS that may now go
// out each take their own, and a drained connection ends.
func (m *machine) after(now time.Time) {
	defer func() {
		if len(m.toRaise) > 0 && m.raiseAt.IsZero() {
			m.raiseAt = now.Add(_raiseDelay)
		}
	}()
	m.cut()
	for len(m.held) > 0 && m.canStart() {
		h := m.held[0]
		m.held = m.held[1:]
		m.writeHeaders(h.id, m.streams[h.id], h.fields, h.end, h.prio)
		m.emit(sendCredit{id: h.id})
		m.cut()
	}
	if m.phase == phaseDraining && m.stack.GoAway.Drain == wiredin.DrainClose &&
		len(m.streams) == 0 {
		m.closeWith(m.goAway)
		m.cut()
	}
}

// canStart reports whether a stream's HEADERS may go out now.
func (m *machine) canStart() bool {
	switch {
	case m.phase == phasePreface &&
		(m.stack.Start == wiredin.StartAfterSettings || !m.startAt.IsZero()):
		return false
	case m.phase != phasePreface && m.phase != phaseReady:
		return false
	}
	return int64(len(m.streams)-len(m.held)) < int64(m.peerMaxStreams)
}

// priority returns the priority data stream id's HEADERS carry, or nil for none.
// own is the request's own, which takes the place of the stack's.
func (m *machine) priority(id uint32, own *wiredin.H2Priority) *wiredin.H2Priority {
	if own == nil {
		own = m.stack.Priority
	}
	if own == nil || !m.stack.PriorityChain {
		return own
	}
	p := *own
	newest := uint32(0)
	for open, s := range m.streams {
		if open != id && s.send != sendHeld {
			newest = max(newest, open)
		}
	}
	if newest > 0 {
		p.StreamDep = newest
	}
	return &p
}

// writeHeaders encodes a stream's block and writes it as HEADERS and CONTINUATIONs, none
// above the server's max frame size.
func (m *machine) writeHeaders(
	id uint32, s *stream, fields []wiredin.HeaderField, end bool, own *wiredin.H2Priority,
) {
	s.send = sendBody
	if end {
		s.send = sendDone
	}
	s.sendWindow = m.peerWindow
	m.block = m.enc.Append(m.block[:0], fields)

	prio := m.priority(id, own)
	room := int(m.peerMaxFrame)
	if prio != nil {
		room -= _priorityLen
	}
	fragment, rest := cutAt(m.block, room)
	var flags frameFlags
	if end {
		flags |= flagEndStream
	}
	if len(rest) == 0 {
		flags |= flagEndHeaders
	}
	m.out = appendHeaders(m.out, id, flags, prio, fragment)
	for len(rest) > 0 {
		fragment, rest = cutAt(rest, int(m.peerMaxFrame))
		m.out = appendContinuation(m.out, id, len(rest) == 0, fragment)
	}
	if inc := m.stack.StreamWindowIncrement; inc > 0 {
		m.out = appendWindowUpdate(m.out, id, inc)
		s.recvWindow += int64(inc)
		s.recvAvail += int64(inc)
	}
	m.holdFirst = false
	if m.stack.StreamWindowSize > 0 {
		m.opened = append(m.opened, id)
	}
	if !end && m.stack.Writes.HeadersWithBody {
		m.lazyEnd = len(m.out)
	}
}

func cutAt(b []byte, n int) (head, tail []byte) {
	n = min(n, len(b))
	return b[:n], b[n:]
}

// appendFields appends req's header list: the pseudo-fields in the stack's order, then
// the template merged with the caller's fields. A caller's Host field is the :authority.
func (m *machine) appendFields(
	dst []wiredin.HeaderField, req *wire.Request,
) []wiredin.HeaderField {
	authority := req.Authority
	for _, f := range req.Header {
		if strings.EqualFold(f.Name, "host") {
			authority = f.Value
			break
		}
	}
	path := req.Path
	if path == "" {
		path = "/"
	}
	for _, p := range m.stack.PseudoOrder {
		switch p {
		case wiredin.PseudoMethod:
			dst = append(dst, wiredin.HeaderField{Name: ":method", Value: req.Method})
		case wiredin.PseudoAuthority:
			dst = append(dst, wiredin.HeaderField{Name: ":authority", Value: authority})
		case wiredin.PseudoScheme:
			dst = append(dst, wiredin.HeaderField{Name: ":scheme", Value: req.Scheme})
		case wiredin.PseudoPath:
			dst = append(dst, wiredin.HeaderField{Name: ":path", Value: path})
		}
	}
	if t := req.Tunnel; t != nil {
		dst = append(dst, wiredin.HeaderField{Name: ":protocol", Value: t.Protocol})
		return m.appendRegular(dst, t.Headers, req.Header, t.Computed)
	}
	var buf [2]wiredin.HeaderField
	computed := buf[:0]
	if req.Traceparent != "" {
		computed = append(computed, wiredin.HeaderField{Name: "traceparent", Value: req.Traceparent})
	}
	switch {
	case req.Body != nil && req.ContentLength >= 0:
		computed = append(computed, wiredin.HeaderField{
			Name: "content-length", Value: strconv.FormatInt(req.ContentLength, 10),
		})
	case req.Body == nil && expectsBody(req.Method):
		computed = append(computed, wiredin.HeaderField{Name: "content-length", Value: "0"})
	}
	headers := m.stack.Headers
	if len(m.stack.BodyHeaders) > 0 && (req.Body != nil || expectsBody(req.Method)) {
		headers = m.stack.BodyHeaders
	}
	return m.appendRegular(dst, headers, req.Header, computed)
}

// appendRegular appends the fields after the pseudo-fields.
func (m *machine) appendRegular(
	dst []wiredin.HeaderField, t wiredin.HeaderTemplate, caller, computed []wiredin.HeaderField,
) []wiredin.HeaderField {
	dst = layout.MergeH2(dst, t, caller, computed)
	if m.stack.SplitCookies {
		return splitCookies(dst)
	}
	return dst
}

// splitCookies puts each pair of a cookie field in a field of its own.
func splitCookies(fields []wiredin.HeaderField) []wiredin.HeaderField {
	for i := 0; i < len(fields); i++ {
		if fields[i].Name != "cookie" {
			continue
		}
		pair, rest, more := strings.Cut(fields[i].Value, "; ")
		fields[i].Value = pair
		if more {
			fields = slices.Insert(fields, i+1, wiredin.HeaderField{Name: "cookie", Value: rest})
		}
	}
	return fields
}

// expectsBody reports whether a request with no body still states its length as 0, as
// h1 does for these methods.
func expectsBody(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH"
}

// live returns a stream whose HEADERS went out, or nil.
func (m *machine) live(id uint32) *stream {
	if s := m.streams[id]; s != nil && s.send != sendHeld {
		return s
	}
	return nil
}

func (m *machine) closeIfDone(now time.Time, id uint32, s *stream) {
	if s.send == sendDone && s.recv == recvDone {
		m.remove(now, id)
		m.emit(streamClosed{id: id})
	}
}

func (m *machine) remove(now time.Time, id uint32) {
	delete(m.streams, id)
	m.held = slices.DeleteFunc(m.held, func(h heldHeaders) bool { return h.id == id })
	if len(m.streams) == 0 {
		m.idleSince = now
	}
}

// ids returns the stream ids in ascending order, which is open order.
func (m *machine) ids() []uint32 {
	return slices.Sorted(maps.Keys(m.streams))
}

func (m *machine) emit(d delivery) { m.events = append(m.events, d) }

// cut ends the current socket write, unless the preface waits for the first request or the
// write ends in a frame that waits for more.
func (m *machine) cut() {
	if m.holdFirst || m.whole || m.waiting() == 0 || m.lazyEnd == len(m.out) {
		return
	}
	m.cuts = append(m.cuts, len(m.out))
	m.toRaise = append(m.toRaise, m.opened...)
	m.opened = m.opened[:0]
}

// raiseWindows gives the streams whose HEADERS went out their StreamWindowSize. curl
// compares its size with the window nghttp2 holds, which is 65535 until the server
// acknowledges our SETTINGS, and sends the difference twice: once from
// nghttp2_session_set_local_window_size and once from nghttp2_submit_window_update.
func (m *machine) raiseWindows() {
	window := int64(_defaultWindow)
	if m.settingsAcked {
		window = m.ownWindow
	}
	inc := int64(m.stack.StreamWindowSize) - window
	for _, id := range m.toRaise {
		s := m.live(id)
		if s == nil || s.recv == recvDone || m.phase == phaseClosed {
			continue
		}
		m.out = appendWindowUpdate(m.out, id, uint32(inc))
		m.out = appendWindowUpdate(m.out, id, uint32(inc))
		s.recvWindow += 2 * inc
		s.recvAvail += 2 * inc
	}
	m.toRaise, m.raiseAt = m.toRaise[:0], time.Time{}
}

// waiting returns how many bytes the current socket write holds.
func (m *machine) waiting() int {
	if len(m.cuts) == 0 {
		return len(m.out)
	}
	return len(m.out) - m.cuts[len(m.cuts)-1]
}
