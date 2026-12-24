package h2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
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
	}
}

// awaitFirst returns the start of the request body, or nil when it is not ready within
// _bodyGrace, for then the HEADERS go to the loop without it.
func (cl *call) awaitFirst() *opSend {
	t := time.NewTimer(_bodyGrace)
	defer t.Stop()
	select {
	case o, ok := <-cl.first:
		if ok {
			return &o
		}
	case <-t.C:
	}
	return nil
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

// body is a response body. Every byte it hands out goes back to the server's windows.
type body struct {
	c      *Conn
	cl     *call
	resp   *wire.Response
	stop   func() bool // stops the request context's cancellation
	done   bool        // Read returned io.EOF or an error
	closed bool
}

var _ io.ReadCloser = (*body)(nil)

func (b *body) Read(p []byte) (int, error) {
	if b.closed {
		return 0, wire.ErrBodyClosed
	}
	n, err := b.cl.read(p)
	if n > 0 {
		b.c.do(opConsumed{cl: b.cl, n: n})
	}
	if err != nil && !b.done {
		b.done = true
		if err == io.EOF {
			b.resp.Trailer = b.cl.trailer
		}
		b.finish()
	}
	return n, err
}

// Close returns unread bytes to the windows and resets a stream still receiving with
// CANCEL.
func (b *body) Close() error {
	if b.closed {
		return nil
	}
	b.closed = true
	if !b.done {
		b.done = true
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

// sendBody reads one chunk ahead, so that END_STREAM rides on the last DATA frame rather
// than on an empty one of its own, unless the stack says EndStreamAlone. It offers the first
// chunk to the RoundTrip that opens the stream, and hands the loop nothing before that.
func (c *Conn) sendBody(cl *call, r io.Reader, length int64) error {
	src := bodySource{r: r, rest: length, fill: c.dataFilled}
	cur, next := make([]byte, _bodyChunk), make([]byte, _bodyChunk)
	n, eof, err := src.read(cur)
	for started := false; ; started = true {
		var m int
		var nextEOF bool
		if err == nil && !eof {
			m, nextEOF, err = src.read(next)
			eof = m == 0
		}
		sent := false
		if !started {
			if err != nil {
				close(cl.first)
			} else {
				cl.first <- opSend{cl: cl, p: cur[:n], end: eof}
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
		if !c.sendAll(cl, cur[:n], eof, sent) || eof {
			return nil
		}
		cur, next, n, eof = next, cur, m, nextEOF
	}
}

// sendAll hands p to the loop until it all went out, waiting for credit between tries,
// and reports false once the stream ended. sent says that the loop has p already.
func (c *Conn) sendAll(cl *call, p []byte, end, sent bool) bool {
	for ; ; sent = false {
		if !sent {
			select {
			case c.ops <- opSend{cl: cl, p: p, end: end}:
			case <-c.looped:
				return false
			}
		}
		var r sendResult
		select {
		case r = <-cl.sent:
		case <-cl.gone.Done():
			return false
		}
		switch p = p[r.n:]; {
		case r.err != nil:
			return false
		case r.done, !end && len(p) == 0:
			return true
		case r.n > 0:
			continue
		}
		select {
		case <-cl.credit:
		case <-cl.gone.Done():
			return false
		}
	}
}

// bodySource reads a request body: a known length ends once that many bytes were read,
// and -1 at EOF.
type bodySource struct {
	r    io.Reader
	rest int64
	fill bool // read fills p unless the body ends first (DataFilled)
}

// read reads at least one byte unless the body ended, and reports whether it did.
func (s *bodySource) read(p []byte) (int, bool, error) {
	if s.rest == 0 {
		return 0, true, nil
	}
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
	return n, eof, nil
}
