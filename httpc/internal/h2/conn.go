package h2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	// _writeHighWater is how many bytes may wait for the socket before request bodies
	// pause, so a slow socket rather than the server's window bounds memory.
	_writeHighWater = 64 << 10
	// _closeFlush bounds the last socket writes, such as our GOAWAY, once a connection ends.
	_closeFlush = 250 * time.Millisecond
	// _bodyChunk is the most request body bytes one send hands the loop.
	_bodyChunk = 16 << 10
)

var (
	// errConnLost wraps the socket error that ended a connection.
	errConnLost  = errors.New("h2: connection lost")
	errShortBody = errors.New("h2: request body is shorter than its ContentLength")
)

// Conn is one HTTP/2 connection: a loop goroutine that owns the machine, a reader that
// parses frames and a writer that makes the socket writes.
//
// A pool takes a stream with Reserve and then makes exactly one RoundTrip with it. The
// connection reports its end once, through the onGone hook given to New.
type Conn struct {
	nc     net.Conn
	gate   gate
	onGone func(*Conn, error)
	// controlRecords cuts each write into records as H2Writes.ControlRecords says.
	controlRecords  bool
	headersWithBody bool          // H2Writes.HeadersWithBody
	bodyFirst       bool          // H2Writes.BodyFirst
	dataFilled      bool          // H2Writes.Data is DataFilled
	emptyInHeaders  bool          // EmptyBodyInHeaders
	errorNoNotify   bool          // GoAwayPolicy.ErrorNoNotify
	tooLargeResets  bool          // GoAwayPolicy.TooLargeResets
	errorLinger     time.Duration // GoAwayPolicy.ErrorLinger
	unread          bool          // the server sent more after the end; the reader's until it returns

	ops     chan op       // unbuffered: callers → loop
	frames  chan arrival  // unbuffered: reader → loop, frames in memory the loop may keep
	ioErr   chan error    // size 2: the reader's and the writer's single failure each
	kick    chan struct{} // size 1: loop → writer, "pending is not empty"
	drained chan struct{} // size 1: writer → loop, queued fell under _writeHighWater
	quit    chan struct{} // closed by Close and Abort
	aborted atomic.Bool   // Abort came first
	resets  atomic.Bool   // ResetOnClose was called
	tunnels atomic.Bool   // the server's SETTINGS allow a request with a Tunnel
	settled chan struct{} // closed once its first SETTINGS arrived
	deaf    chan struct{} // closed once the loop takes no more frames
	looped  chan struct{} // closed once the loop takes no more input
	done    chan struct{} // closed once the loop, reader and writer returned

	wmu     sync.Mutex
	pending [][]byte // each element is one socket write
	queued  int      // bytes in pending or being written

	closeOnce sync.Once
	err       error // why the connection ended; written before looped closes
}

var _ io.Closer = (*Conn)(nil)

// New starts a connection over nc, whose TLS handshake negotiated h2. The preface,
// SETTINGS, connection WINDOW_UPDATE and PRIORITY frames go out at once, or with the first
// request under RequestWithPreface. s must be valid (wiredin.HTTPStack.Validate).
//
// onGone, which may be nil, is called once from the connection's own goroutine after it
// ended and its socket closed, holding no lock, with why it ended: the server's
// *wire.GoAwayError once a drained connection closed, a *wire.ConnError, errIdle after
// idleTimeout without streams (never under 0), errPingTimeout, errClosed after Close or
// Abort, or an error wrapping errConnLost. onGone must not call Close.
func New(
	nc net.Conn, s wiredin.H2Stack, idleTimeout time.Duration, onGone func(*Conn, error),
) *Conn {
	c := &Conn{
		nc:              nc,
		onGone:          onGone,
		controlRecords:  s.Writes.ControlRecords,
		headersWithBody: s.Writes.HeadersWithBody,
		bodyFirst:       s.Writes.BodyFirst,
		dataFilled:      s.Writes.Data == wiredin.DataFilled,
		emptyInHeaders:  s.EmptyBodyInHeaders,
		errorNoNotify:   s.GoAway.ErrorNoNotify,
		tooLargeResets:  s.GoAway.TooLargeResets,
		errorLinger:     s.GoAway.ErrorLinger,
		ops:             make(chan op),
		frames:          make(chan arrival),
		ioErr:           make(chan error, 2),
		kick:            make(chan struct{}, 1),
		drained:         make(chan struct{}, 1),
		quit:            make(chan struct{}),
		settled:         make(chan struct{}),
		deaf:            make(chan struct{}),
		looped:          make(chan struct{}),
		done:            make(chan struct{}),
	}
	l := &loop{
		c:         c,
		m:         newMachine(s, idleTimeout, time.Now()),
		calls:     make(map[uint32]*call),
		readDone:  make(chan struct{}),
		writeDone: make(chan struct{}),
	}
	r := newReader(c, s)
	go func() {
		defer close(l.readDone)
		r.run()
	}()
	go func() {
		defer close(l.writeDone)
		c.write()
	}()
	go l.run()
	return c
}

// Reserve takes a stream for one RoundTrip that must follow. It fails once the connection
// takes no new streams: it is draining after the server's GOAWAY, closing, idle-closing,
// ended, or out of stream ids. Past the server's SETTINGS_MAX_CONCURRENT_STREAMS the
// stream waits on the connection until a slot frees.
func (c *Conn) Reserve() bool { return c.gate.reserve() }

// Release gives back a stream Reserve took, in place of the RoundTrip.
func (c *Conn) Release() { c.do(opRelease{}) }

// Tunnels reports whether the server has allowed requests with a Tunnel, with
// SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441).
func (c *Conn) Tunnels() bool { return c.tunnels.Load() }

// AwaitTunnels is Tunnels once the server's first SETTINGS arrived. It reports false when ctx or
// the connection ends first.
func (c *Conn) AwaitTunnels(ctx context.Context) bool {
	select {
	case <-c.settled:
	case <-c.looped:
	case <-ctx.Done():
	}
	return c.Tunnels()
}

// Retire makes every later Reserve fail; streams already taken go on.
func (c *Conn) Retire() { c.gate.shut() }

// RoundTrip sends req on the stream Reserve took and returns the response head. The
// request body goes out from a goroutine of its own, in chunks as the windows allow. Under
// req.Expect, a request that carries Expect: 100-continue holds its body back as that says.
//
// Cancelling ctx resets the stream with CANCEL: before the head RoundTrip returns ctx's
// error, and after it the body's Read does. A failure caused by the connection ending
// before the head wraps wire.ErrConnClosed; a stream the server refused or left
// unprocessed fails with its *wire.StreamError or *wire.GoAwayError.
//
// The body of a 2xx to a request with a Tunnel is a wire.Conn, which holds the stream until its
// Close, whatever becomes of ctx.
func (c *Conn) RoundTrip(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if err := ctx.Err(); err != nil {
		c.do(opRelease{})
		return nil, err
	}
	var rc io.ReadCloser
	if req.Body != nil {
		var err error
		if rc, err = req.Body(); err != nil {
			c.do(opRelease{})
			return nil, fmt.Errorf("open request body: %w", err)
		}
		if c.emptyInHeaders && req.ContentLength == 0 {
			rc.Close()
			rc = nil
		}
	}
	cl := newCall()
	cl.tunnel = req.Tunnel
	open := opOpen{cl: cl, req: req}
	switch {
	case rc == nil:
		close(cl.pumped)
	case req.Expect != nil && layout.ExpectsContinue(req.Header):
		cl.expect = req.Expect
		go c.pump(cl, rc, req.ContentLength)
	default:
		go c.pump(cl, rc, req.ContentLength)
		if c.headersWithBody {
			open.first = c.awaitFirst(ctx, cl)
		}
		if err := ctx.Err(); err != nil {
			c.do(opRelease{})
			cl.leave()
			<-cl.pumped
			return nil, err
		}
	}
	select {
	case c.ops <- open:
		cl.opened <- open.first != nil
	case <-c.looped:
		cl.leave()
		<-cl.pumped
		err := headErr(c.err)
		if errors.Is(err, wire.ErrConnClosed) {
			err = &wire.UnsentError{Err: err}
		}
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		c.do(opReset{cl: cl, code: wire.ErrCodeCancel, err: ctx.Err()})
	})
	h := <-cl.head
	if h.err != nil {
		stop()
		<-cl.pumped
		if cl.held && ctx.Err() != nil {
			return nil, &wire.HeldBodyError{Err: h.err}
		}
		return nil, headErr(h.err)
	}
	resp := &wire.Response{StatusCode: h.status, Proto: wire.ProtoH2, Header: h.header}
	if cl.tunnel != nil && h.status/100 == 2 {
		if !stop() {
			return nil, ctx.Err()
		}
		resp.Body = &tunnel{c: c, cl: cl}
		return resp, nil
	}
	resp.Body = &body{c: c, cl: cl, resp: resp, stop: stop}
	return resp, nil
}

// headErr marks a failure that came from the connection ending, rather than from the
// server's answer for this stream, as one that happened before the response.
func headErr(err error) error {
	switch {
	case errors.Is(err, errConnLost), errors.Is(err, errClosed), errors.Is(err, errIdle),
		errors.Is(err, errPingTimeout), errors.Is(err, errNoStreamIDs):
		return fmt.Errorf("%w: %w", wire.ErrConnClosed, err)
	}
	return err
}

// Close ends the connection: a GOAWAY when the stack's OnClose says so, then the socket.
// Streams still open fail. It waits for the connection's goroutines and is idempotent.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() { close(c.quit) })
	<-c.done
	return nil
}

// ResetOnClose has Close, and the end of an idle connection, reset the TCP connection.
func (c *Conn) ResetOnClose() { c.resets.Store(true) }

// Abort is Close with neither GOAWAY nor close_notify.
func (c *Conn) Abort() {
	c.closeOnce.Do(func() {
		c.aborted.Store(true)
		close(c.quit)
	})
	<-c.done
}

// do hands the loop an input, or drops it once the loop has ended.
func (c *Conn) do(o op) {
	select {
	case c.ops <- o:
	case <-c.looped:
	}
}

// backlog returns how many bytes wait for the socket.
func (c *Conn) backlog() int {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.queued
}

// write makes one socket write per element of pending, in order, until the loop ends; then
// it writes what is left, such as our GOAWAY, under the deadline the loop set.
func (c *Conn) write() {
	for {
		select {
		case <-c.kick:
		case <-c.looped:
			c.writeOut()
			return
		}
		if err := c.writeOut(); err != nil {
			c.ioErr <- fmt.Errorf("%w: write: %w", errConnLost, err)
			return
		}
	}
}

func (c *Conn) writeOut() error {
	c.wmu.Lock()
	batch := c.pending
	c.pending = nil
	c.wmu.Unlock()
	for _, w := range batch {
		if err := c.writeOne(w); err != nil {
			return err
		}
		c.wmu.Lock()
		was := c.queued
		c.queued -= len(w)
		now := c.queued
		c.wmu.Unlock()
		if was >= _writeHighWater && now < _writeHighWater {
			select {
			case c.drained <- struct{}{}:
			default:
			}
		}
	}
	return nil
}

// writeOne makes one socket write of w, in the TLS records the stack gives it.
func (c *Conn) writeOne(w []byte) error {
	if c.controlRecords {
		if recs := controlRecords(w); len(recs) > 1 {
			return wire.WriteRecords(c.nc, recs...)
		}
	}
	_, err := c.nc.Write(w)
	return err
}

// controlRecords cuts a socket write into the records H2Writes.ControlRecords gives it: the
// preface, each control frame, and each run of HEADERS, CONTINUATION and DATA frames.
func controlRecords(w []byte) [][]byte {
	var recs [][]byte
	start, i := 0, 0
	if strings.HasPrefix(string(w), _clientPreface) {
		i = len(_clientPreface)
		recs, start = append(recs, w[:i]), i
	}
	for i+_frameHeaderLen <= len(w) {
		length := int(w[i])<<16 | int(w[i+1])<<8 | int(w[i+2])
		end := min(len(w), i+_frameHeaderLen+length)
		switch frameType(w[i+3]) {
		case frameHeaders, frameContinuation, frameData:
		default:
			if i > start {
				recs = append(recs, w[start:i])
			}
			recs, start = append(recs, w[i:end]), end
		}
		i = end
	}
	if start < len(w) {
		recs = append(recs, w[start:])
	}
	return recs
}

// op is an input from a caller to the loop.
type op interface{ isOp() }

type (
	// opOpen starts a stream for a reservation. first, when set, is the start of the request
	// body, so that nothing comes between its HEADERS and DATA; the loop answers it as an
	// opSend.
	opOpen struct {
		cl    *call
		req   *wire.Request
		first *opSend
	}
	// opRelease gives back a reservation whose RoundTrip failed before opening.
	opRelease struct{}
	// opSend hands request body bytes to the stream; the loop answers on cl.sent.
	opSend struct {
		cl  *call
		p   []byte
		end bool
		// cuts are the lengths of the DATA frames before the last, for a tunnel.
		cuts []int
		// over ends a tunnel's stream in the same write, once p went out.
		over bool
	}
	// opConsumed is response body bytes the caller read.
	opConsumed struct {
		cl *call
		n  int
	}
	// opReset ends a stream with RST_STREAM(code) and fails it with err.
	opReset struct {
		cl   *call
		code wire.ErrCode
		err  error
	}
	// opClose is the response body closed: unread bytes go back to the windows, and a
	// stream still receiving is reset with CANCEL.
	opClose struct{ cl *call }
)

func (opOpen) isOp()     {}
func (opRelease) isOp()  {}
func (opSend) isOp()     {}
func (opConsumed) isOp() {}
func (opReset) isOp()    {}
func (opClose) isOp()    {}

// arrival is a server's frame on its way to the loop. joined is set when it came in one read
// with the frame before it.
type arrival struct {
	in     inbound
	joined bool
}

// loop is the state the loop goroutine owns.
type loop struct {
	c     *Conn
	m     *machine
	calls map[uint32]*call // streams the machine holds, by id
	timer *time.Timer      // the machine's idle deadline
	// starved is a body send refused while the socket was behind.
	starved bool
	// idleHeld is an idle deadline passed while a reservation's input was on its way;
	// the timer waits for that input.
	idleHeld bool
	settled  bool // c.settled is closed

	readDone, writeDone chan struct{}
}

func (l *loop) run() {
	c := l.c
	l.timer = time.NewTimer(time.Hour)
	l.timer.Stop()
	l.settle(time.Now())
	for l.m.ended() == nil {
		var now time.Time
		select {
		case f := <-c.frames:
			now = time.Now()
			if !f.joined {
				l.m.woke = false
			}
			l.m.onFrame(now, f.in)
		case o := <-c.ops:
			now = time.Now()
			l.apply(now, o)
		case err := <-c.ioErr:
			now = time.Now()
			if errors.Is(err, io.EOF) {
				l.m.hangup(now, err)
			} else {
				l.m.abort(now, err)
			}
		case <-c.drained:
			now = time.Now()
			if l.starved && c.backlog() < _writeHighWater {
				l.starved = false
				l.credit(0)
			}
		case <-l.timer.C:
			now = time.Now()
			l.expire(now)
		case <-c.quit:
			now = time.Now()
			if c.aborted.Load() {
				l.m.abort(now, errClosed)
			} else {
				l.m.close(now)
			}
		}
		l.settle(now)
	}
	l.end()
}

// settle hands out what the last input produced: whether new streams are still taken, stream
// events, socket writes, and the idle timer. The gate shuts before a stream learns that the
// server's GOAWAY left it out, so that its resend goes to another connection.
func (l *loop) settle(now time.Time) {
	if !l.m.accepting() {
		l.c.gate.shut()
	}
	if l.m.phase != phasePreface {
		l.c.tunnels.Store(l.m.peerConnect)
		if !l.settled {
			l.settled = true
			close(l.c.settled)
		}
	}
	if !l.m.lingers { // else end tells the streams, once the wait is over
		l.deliver(now)
	}
	if writes := l.m.flush(); len(writes) > 0 {
		n := 0
		for _, w := range writes {
			n += len(w)
		}
		l.c.wmu.Lock()
		l.c.pending = append(l.c.pending, writes...)
		l.c.queued += n
		l.c.wmu.Unlock()
		select {
		case l.c.kick <- struct{}{}:
		default:
		}
	}
	if d := l.m.deadline(); d.IsZero() || l.idleHeld {
		l.timer.Stop()
	} else {
		l.timer.Reset(d.Sub(now))
	}
}

// expire hands the machine its deadline: an idle PING, or the end of an idle connection
// unless a reservation is about to open a stream on it.
func (l *loop) expire(now time.Time) {
	if d := l.m.closeAt(); !d.IsZero() && !now.Before(d) && !l.c.gate.closeIdle() {
		l.idleHeld = true
		return
	}
	l.m.tick(now)
}

func (l *loop) apply(now time.Time, o op) {
	l.idleHeld = false
	switch o := o.(type) {
	case opOpen:
		l.c.gate.release()
		open := l.m.open
		switch {
		case o.cl.expect != nil:
			open, o.cl.waits = l.m.openAlone, true
		case o.cl.tunnel != nil:
			open = l.m.openAlone
		case l.c.dataFilled && o.req.Body != nil && o.first == nil:
			open = l.m.openSlow
		}
		id, err := open(now, o.req)
		if err != nil {
			l.fail(now, o.cl, err)
			return
		}
		o.cl.id = id
		l.calls[id] = o.cl
		if o.first != nil {
			o.cl.sent <- l.send(now, *o.first)
		}
	case opRelease:
		l.c.gate.release()
	case opSend:
		o.cl.sent <- l.send(now, o)
	case opConsumed:
		l.m.consumed(now, o.cl.id, o.n)
	case opReset:
		if l.live(o.cl) {
			l.m.reset(now, o.cl.id, o.code)
		}
		l.fail(now, o.cl, o.err)
	case opClose:
		switch {
		case !l.live(o.cl):
		case o.cl.tunnel != nil:
			l.endTunnel(now, o.cl)
		default:
			l.m.reset(now, o.cl.id, wire.ErrCodeCancel)
		}
		l.m.consumed(now, o.cl.id, o.cl.discard())
		l.leave(o.cl)
	}
}

// endTunnel ends what is left of a tunnel's stream: with RST_STREAM(CANCEL), or with nothing
// where the server ended its half and the client does not end its own (Firefox), or always with
// RST_STREAM(NO_ERROR) (Safari).
func (l *loop) endTunnel(now time.Time, cl *call) {
	if cl.tunnel.Resets {
		l.m.reset(now, cl.id, wire.ErrCodeNo)
		return
	}
	if l.m.serverEnded(cl.id) && !cl.tunnel.EndStream {
		l.m.forget(now, cl.id)
		return
	}
	l.m.reset(now, cl.id, wire.ErrCodeCancel)
}

func (l *loop) send(now time.Time, o opSend) sendResult {
	o.cl.waits = false
	if !l.live(o.cl) {
		return sendResult{err: errStreamClosed}
	}
	if l.c.backlog() >= _writeHighWater {
		l.starved = true
		return sendResult{}
	}
	l.m.whole = len(o.cuts) > 0
	var r sendResult
	for rest := o.p; ; {
		k := len(rest)
		if len(o.cuts) > 0 {
			k, o.cuts = o.cuts[0], o.cuts[1:]
		}
		last := k == len(rest)
		var n int
		n, r.done, r.err = l.m.send(now, o.cl.id, rest[:k], o.end && last)
		if r.n += n; n < k || r.err != nil || last {
			break
		}
		rest = rest[k:]
	}
	if o.over && r.n == len(o.p) && r.err == nil {
		l.endTunnel(now, o.cl)
	}
	if o.cl.tunnel != nil {
		l.m.push()
	}
	return r
}

// deliver routes the machine's stream events to the calls. A response that ended while
// its request body was still going out is reset with NO_ERROR, as x/net does; one that
// waits for the server's 100 (Continue) ends itself.
func (l *loop) deliver(now time.Time) {
	for ds := l.m.deliveries(); len(ds) > 0; ds = l.m.deliveries() {
		var ended []*call
		for _, d := range ds {
			if c, ok := d.(sendCredit); ok {
				l.credit(c.id)
				continue
			}
			cl := l.calls[deliveryID(d)]
			if cl == nil {
				continue
			}
			switch d := d.(type) {
			case gotHead:
				if d.end {
					cl.push(nil, true, nil)
					ended = append(ended, cl)
				}
				cl.headSent = true
				cl.open = cl.tunnel != nil && d.status/100 == 2
				cl.head <- headResult{status: d.status, header: d.header}
				if cl.waits {
					cl.decide(d.status < 300 && cl.expect.BodyOnSuccess)
				}
			case gotContinue:
				cl.decide(true)
			case gotData:
				cl.push(d.data, d.end, nil)
				if d.end {
					ended = append(ended, cl)
				}
			case gotTrailer:
				cl.push(nil, true, d.trailer)
				ended = append(ended, cl)
			case streamClosed:
				l.leave(cl)
			case streamFailed:
				l.fail(now, cl, d.err)
			}
		}
		for _, cl := range ended {
			switch {
			case !l.live(cl), cl.waits, cl.open: // an open tunnel ends with its Close
			case cl.tunnel != nil:
				l.endTunnel(now, cl)
			default:
				l.m.reset(now, cl.id, wire.ErrCodeNo)
			}
		}
	}
}

func deliveryID(d delivery) uint32 {
	switch d := d.(type) {
	case gotHead:
		return d.id
	case gotContinue:
		return d.id
	case gotData:
		return d.id
	case gotTrailer:
		return d.id
	case streamClosed:
		return d.id
	case streamFailed:
		return d.id
	}
	return 0
}

// credit wakes the body pump of stream id, or of every stream when id is 0.
func (l *loop) credit(id uint32) {
	if id != 0 {
		if cl := l.calls[id]; cl != nil {
			kick(cl.credit)
		}
		return
	}
	for _, cl := range l.calls {
		kick(cl.credit)
	}
}

// fail ends a call with err: its RoundTrip or body gets err, and its unread body bytes go
// back to the connection window. The machine must no longer hold the stream.
func (l *loop) fail(now time.Time, cl *call, err error) {
	if !cl.headSent {
		cl.headSent = true
		cl.head <- headResult{err: err}
	}
	l.m.consumed(now, cl.id, cl.fail(err))
	l.leave(cl)
}

func (l *loop) leave(cl *call) {
	if l.live(cl) {
		delete(l.calls, cl.id)
	}
	cl.leave()
}

func (l *loop) live(cl *call) bool { return cl.id != 0 && l.calls[cl.id] == cl }

// end stops the connection: the writer gets _closeFlush for what is left, then the socket
// closes, which stops the reader.
func (l *loop) end() {
	c := l.c
	err := l.m.ended()
	c.err = err
	c.gate.shut()
	l.timer.Stop()
	_ = c.nc.SetWriteDeadline(time.Now().Add(_closeFlush))
	close(c.deaf)
	reset := false
	if l.m.lingers {
		reset = l.linger() && c.unread
		l.deliver(time.Now())
	}
	close(c.looped)
	<-l.writeDone
	reset = reset || c.resets.Load() && (errors.Is(err, errIdle) || errors.Is(err, errClosed))
	ce, broken := errors.AsType[*wire.ConnError](err)
	if reset || broken && c.tooLargeResets && (ce.Cause == wiredin.CauseDataTooLarge ||
		ce.Cause == wiredin.CauseFrameTooLarge) {
		wire.ResetOnClose(c.nc)
	}
	if c.aborted.Load() || broken && c.errorNoNotify {
		wire.CloseSocket(c.nc)
	}
	c.nc.Close()
	<-l.readDone
	if c.onGone != nil {
		c.onGone(c, err)
	}
	close(c.done)
}

// linger waits for the server to close the socket or to send more, which ends the reader, or for
// the client's Close, a request that sends more body, or ErrorLinger's end. It reports
// whether the reader ended.
func (l *loop) linger() bool {
	t := time.NewTimer(l.c.errorLinger)
	defer t.Stop()
	for {
		select {
		case <-l.readDone:
			return true
		case o := <-l.c.ops:
			if !l.applyLast(o) {
				return false
			}
		case <-t.C:
			return false
		case <-l.c.quit:
			return false
		}
	}
}

// applyLast is apply for a connection that lingers, whose streams the machine no longer holds. It
// reports false for request body, which finds the connection ended.
func (l *loop) applyLast(o op) bool {
	switch o := o.(type) {
	case opOpen:
		l.c.gate.release()
		l.fail(time.Now(), o.cl, l.m.ended())
	case opRelease:
		l.c.gate.release()
	case opSend:
		o.cl.sent <- sendResult{err: errStreamClosed}
		return !l.live(o.cl)
	case opReset:
		l.fail(time.Now(), o.cl, o.err)
	case opClose:
		o.cl.discard()
		l.leave(o.cl)
	}
	return true
}

// gate lets a pool reserve streams without racing the loop's decision to stop taking
// them. The high half is set once the connection takes no new streams; the low half
// counts reservations whose input has not reached the loop.
type gate struct{ v atomic.Uint64 }

const _gateShut = 1 << 32

func (g *gate) reserve() bool {
	for {
		v := g.v.Load()
		if v >= _gateShut {
			return false
		}
		if g.v.CompareAndSwap(v, v+1) {
			return true
		}
	}
}

func (g *gate) release() { g.v.Add(^uint64(0)) }

func (g *gate) shut() { g.v.Or(_gateShut) }

// closeIdle shuts the gate for an idle close, and reports false while a reservation is on
// its way to the loop.
func (g *gate) closeIdle() bool {
	for {
		v := g.v.Load()
		if uint32(v) != 0 {
			return false
		}
		if v >= _gateShut || g.v.CompareAndSwap(v, _gateShut) {
			return true
		}
	}
}

func kick(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
