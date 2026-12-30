package h2

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// _bodyGrace is how long a request waits for the start of its body under HeadersWithBody. A
// body in memory is ready well within it. The clients that write both together do so from
// one thread, where nothing else on the connection comes between them.
const _bodyGrace = time.Millisecond

// call is one request's stream as the loop, the RoundTrip, the request body's pump and the
// response body share it. The loop owns id and headSent; mu guards the response.
type call struct {
	id       uint32 // 0 until the loop opens the stream
	headSent bool

	first  chan opSend     // size 1: the request body's start, or closed when it failed
	opened chan bool       // size 1: the stream's opOpen went out, with first or without
	head   chan headResult // size 1: the loop sends exactly once
	sent   chan sendResult // size 1: the loop answers each opSend
	credit chan struct{}   // size 1: kicked when the send windows may have opened
	ready  chan struct{}   // size 1: kicked when the response moved on
	gone   context.Context // done once the stream left the connection
	leave  context.CancelFunc
	pumped chan struct{} // closed when the request body pump returns

	expect *wiredin.ExpectPolicy // set when the body waits for the server's 100 (Continue)
	waits  bool                  // the loop's: no body was sent yet under expect
	answer chan bool             // size 1: whether the body goes out, once the server answered
	held   bool                  // the stream ended before an answer; set before pumped closes

	tunnel *wire.Tunnel // the request's
	open   bool         // the loop's: the server accepted the tunnel

	mu      sync.Mutex
	buf     [][]byte // response body bytes not yet read
	ended   bool     // END_STREAM arrived
	trailer []wiredin.HeaderField
	err     error
}

type headResult struct {
	status int
	header []wiredin.HeaderField
	err    error
}

// sendResult is the loop's answer to an opSend: n bytes went out, and done means the
// END_STREAM did too. n == 0 without done or err means waiting for credit.
type sendResult struct {
	n    int
	done bool
	err  error
}

func newCall() *call {
	gone, leave := context.WithCancel(context.Background())
	return &call{
		first:  make(chan opSend, 1),
		opened: make(chan bool, 1),
		head:   make(chan headResult, 1),
		sent:   make(chan sendResult, 1),
		credit: make(chan struct{}, 1),
		ready:  make(chan struct{}, 1),
		gone:   gone,
		leave:  leave,
		pumped: make(chan struct{}),
		answer: make(chan bool, 1),
	}
}

// awaitFirst returns the start of the request body, or nil when it is not ready within
// _bodyGrace, for then the HEADERS go to the loop without it. Under BodyFirst it waits as long
// as the body, ctx and the connection last.
func (c *Conn) awaitFirst(ctx context.Context, cl *call) *opSend {
	var late <-chan time.Time
	if !c.bodyFirst {
		t := time.NewTimer(_bodyGrace)
		defer t.Stop()
		late = t.C
	}
	select {
	case o, ok := <-cl.first:
		if ok {
			return &o
		}
	case <-late:
	case <-ctx.Done():
	case <-c.looped:
	}
	return nil
}

// decide tells a body that waits for the server's 100 (Continue) whether to go out. Only the
// first answer counts.
func (cl *call) decide(send bool) {
	select {
	case cl.answer <- send:
	default:
	}
}

// awaitContinue waits for the server's answer to Expect: 100-continue, for as long as the
// policy says, and reports whether the body goes out.
func (cl *call) awaitContinue() bool {
	var late <-chan time.Time
	if cl.expect.Timeout > 0 {
		t := time.NewTimer(cl.expect.Timeout)
		defer t.Stop()
		late = t.C
	}
	select {
	case send := <-cl.answer:
		return send
	case <-late:
		return true
	case <-cl.gone.Done():
		cl.held = true
		return false
	}
}

// push adds response body bytes, which the call now owns, and the end of the response.
func (cl *call) push(p []byte, end bool, trailer []wiredin.HeaderField) {
	cl.mu.Lock()
	if len(p) > 0 {
		cl.buf = append(cl.buf, p)
	}
	if end {
		cl.ended = true
		cl.trailer = trailer
	}
	cl.mu.Unlock()
	kick(cl.ready)
}

// fail ends a response that has not ended with err, and returns how many unread bytes it
// dropped. A response whose END_STREAM arrived stays readable, as in x/net.
func (cl *call) fail(err error) int {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.ended || cl.err != nil {
		return 0
	}
	cl.err = err
	n := cl.drop()
	kick(cl.ready)
	return n
}

// discard drops the unread response for a closed body and returns how many bytes it held.
func (cl *call) discard() int {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.err == nil {
		cl.err = wire.ErrBodyClosed
	}
	n := cl.drop()
	kick(cl.ready)
	return n
}

func (cl *call) drop() int {
	n := 0
	for _, b := range cl.buf {
		n += len(b)
	}
	cl.buf = nil
	return n
}

// read blocks until response body bytes, the end of the response or a failure.
func (cl *call) read(p []byte) (int, error) {
	for {
		cl.mu.Lock()
		switch {
		case cl.err != nil:
			err := cl.err
			cl.mu.Unlock()
			return 0, err
		case len(cl.buf) > 0:
			n := 0
			for n < len(p) && len(cl.buf) > 0 {
				k := copy(p[n:], cl.buf[0])
				n += k
				if cl.buf[0] = cl.buf[0][k:]; len(cl.buf[0]) == 0 {
					cl.buf[0] = nil
					cl.buf = cl.buf[1:]
				}
			}
			cl.mu.Unlock()
			return n, nil
		case cl.ended:
			cl.mu.Unlock()
			return 0, io.EOF
		}
		cl.mu.Unlock()
		<-cl.ready
	}
}

// body is a response body. Every byte it hands out goes back to the server's windows. Close
// may run during a Read, so the first to set over ends the response, and only it.
type body struct {
	c      *Conn
	cl     *call
	resp   *wire.Response
	stop   func() bool // stops the request context's cancellation
	over   atomic.Bool // Read returned io.EOF or an error, or Close came first
	closed atomic.Bool
}

var _ io.ReadCloser = (*body)(nil)

func (b *body) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, wire.ErrBodyClosed
	}
	n, err := b.cl.read(p)
	if n > 0 {
		b.c.do(opConsumed{cl: b.cl, n: n})
	}
	switch {
	case err == nil:
	case b.over.CompareAndSwap(false, true):
		if err == io.EOF {
			b.resp.Trailer = b.cl.trailer
		}
		b.finish()
	case b.closed.Load():
		err = wire.ErrBodyClosed
	}
	return n, err
}

// Close returns unread bytes to the windows and resets a stream still receiving with
// CANCEL.
func (b *body) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	if b.over.CompareAndSwap(false, true) {
		b.c.do(opClose{cl: b.cl})
		b.finish()
	}
	return nil
}

// finish ends the request's hold on its goroutines once the response is over.
func (b *body) finish() {
	b.stop()
	<-b.cl.pumped
}

// tunnel is the body of a response that opened a tunnel.
type tunnel struct {
	c      *Conn
	cl     *call
	closed atomic.Bool
}

var _ wire.Conn = (*tunnel)(nil)

func (t *tunnel) Read(p []byte) (int, error) {
	n, err := t.cl.read(p)
	if n > 0 {
		t.c.do(opConsumed{cl: t.cl, n: n})
	}
	return n, err
}

func (t *tunnel) Write(p []byte) (int, error) { return t.write(p, false) }

// WriteLast ends our half of the stream with p where the client does (Tunnel.EndStream).
func (t *tunnel) WriteLast(p []byte) (int, error) { return t.write(p, t.cl.tunnel.EndStream) }

// WritePieces is Write with each piece in a DATA frame of its own, all in one write to the
// connection as far as the windows let them through.
func (t *tunnel) WritePieces(p []byte, cuts []int, last bool) error {
	o := opSend{
		cl: t.cl, p: p, cuts: cuts, end: last && t.cl.tunnel.EndStream,
		over: last && t.cl.tunnel.Resets,
	}
	select {
	case t.c.ops <- o:
	case <-t.c.looped:
		return t.cl.failure()
	}
	var r sendResult
	select {
	case r = <-t.cl.sent:
	case <-t.cl.gone.Done():
		return t.cl.failure()
	}
	if r.err != nil || r.n == len(p) {
		return r.err
	}
	_, err := t.write(p[r.n:], last) // the windows were shut
	return err
}

// write sends p in DATA frames of at most Tunnel.DataMax octets, each a write of its own. One
// caller writes at a time.
func (t *tunnel) write(p []byte, last bool) (int, error) {
	n, ok := t.c.sendAll(t.cl, p, last, false)
	if !ok {
		return n, t.cl.failure()
	}
	return n, nil
}

// Close ends the stream, and a Read or Write under way.
func (t *tunnel) Close() error {
	if !t.closed.Swap(true) {
		t.c.do(opClose{cl: t.cl})
	}
	return nil
}

// failure is why the stream takes no more octets.
func (cl *call) failure() error {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.err != nil {
		return cl.err
	}
	return errStreamClosed
}

// pump sends the request body. When the stream ends first, it closes rc, which unblocks a
// Read that waits for more of the body, as x/net does.
func (c *Conn) pump(cl *call, rc io.ReadCloser, length int64) {
	defer close(cl.pumped)
	closed := make(chan struct{})
	stop := context.AfterFunc(cl.gone, func() {
		rc.Close()
		close(closed)
	})
	err := c.sendBody(cl, rc, length)
	if stop() {
		rc.Close()
	} else {
		<-closed
	}
	if err != nil {
		c.do(opReset{cl: cl, code: wire.ErrCodeCancel, err: err})
	}
}

// sendBody reads the body into the loop chunk by chunk. END_STREAM rides on the last chunk
// when its end is known by then, which a body of unknown length tells only with a further
// read. It offers the first chunk to the RoundTrip that opens the stream, and hands the loop
// nothing before that.
func (c *Conn) sendBody(cl *call, r io.Reader, length int64) error {
	started := false
	if cl.expect != nil {
		select {
		case <-cl.opened:
		case <-cl.gone.Done():
			return nil
		}
		if !cl.awaitContinue() {
			c.sendAll(cl, nil, true, false)
			return nil
		}
		started = true
	}
	src := bodySource{r: r, rest: length, fill: c.dataFilled}
	buf := make([]byte, _bodyChunk)
	for ; ; started = true {
		n, eof, err := src.read(buf)
		sent := false
		if !started {
			if err != nil {
				close(cl.first)
			} else {
				cl.first <- opSend{cl: cl, p: buf[:n], end: eof}
			}
			select {
			case sent = <-cl.opened:
			case <-cl.gone.Done():
				return nil
			}
		}
		if err != nil {
			return err
		}
		if _, ok := c.sendAll(cl, buf[:n], eof, sent); !ok || eof {
			return nil
		}
	}
}

// sendAll hands p to the loop until it all went out, waiting for credit between tries,
// and returns how much did, and false once the stream ended. sent says that the loop has p
// already. A tunnel's octets go in steps of Tunnel.DataMax, or of what the windows let through.
func (c *Conn) sendAll(cl *call, p []byte, end, sent bool) (n int, ok bool) {
	size := len(p)
	if cl.tunnel != nil {
		size = cmp.Or(cl.tunnel.DataMax, _bodyChunk)
	}
	for ; ; sent = false {
		if !sent {
			step := p[:min(size, len(p))]
			select {
			case c.ops <- opSend{cl: cl, p: step, end: end && len(step) == len(p)}:
			case <-c.looped:
				return n, false
			}
		}
		var r sendResult
		select {
		case r = <-cl.sent:
		case <-cl.gone.Done():
			return n, false
		}
		n += r.n
		switch p = p[r.n:]; {
		case r.err != nil:
			return n, false
		case r.done, !end && len(p) == 0:
			return n, true
		case r.n > 0:
			continue
		}
		select {
		case <-cl.credit:
		case <-cl.gone.Done():
			return n, false
		}
	}
}

// bodySource reads a request body: a known length ends once that many bytes were read,
// and -1 at EOF.
type bodySource struct {
	r    io.Reader
	rest int64
	// fill has read fill p unless the body ends first, and report the end after a full p only
	// with the next read, as OkHttp's sink writes full frames before it learns of the end
	// (DataFilled).
	fill bool
}

// read reads at least one byte unless the body ended, and reports whether it did.
func (s *bodySource) read(p []byte) (int, bool, error) {
	if s.rest == 0 {
		return 0, true, nil
	}
	size := len(p)
	if s.rest > 0 && s.rest < int64(len(p)) {
		p = p[:s.rest]
	}
	n, err := s.r.Read(p)
	for err == nil && (n == 0 || s.fill && n < len(p)) {
		var k int
		k, err = s.r.Read(p[n:])
		n += k
	}
	eof := errors.Is(err, io.EOF)
	if err != nil && !eof {
		return 0, false, fmt.Errorf("read request body: %w", err)
	}
	if s.rest > 0 {
		if s.rest -= int64(n); eof && s.rest > 0 {
			return 0, false, errShortBody
		}
		eof = s.rest == 0
	}
	return n, eof && !(s.fill && n == size && s.rest == 0), nil
}
