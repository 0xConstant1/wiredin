// Package h1 sends requests over one HTTP/1 connection as a profile's client writes them,
// and reads responses with their header order and case kept.
package h1

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	// _maxBodyWrite is the most body bytes one socket write carries.
	_maxBodyWrite = 16 << 10
	// _chunkOverhead is room for a chunk's size line, its CRLF and the last chunk.
	_chunkOverhead = len("4000\r\n\r\n0\r\n\r\n")
	// _alivePeek is how long Alive waits for the server's EOF.
	_alivePeek = time.Millisecond
)

var errUnknownLength = errors.New("h1: HTTP/1.0 cannot send a body of unknown length")

// Conn is one HTTP/1 connection. It has no goroutine; its single holder is the pool's idle
// list or one request, from RoundTrip until the response body ends.
type Conn struct {
	nc     net.Conn
	br     *bufio.Reader
	stack  wiredin.H1Stack
	buf    []byte                // request head and body writes, reused
	fields []wiredin.HeaderField // the merged request head, reused
	watch  *watch                // set while Watch runs
}

// watch is a read that waits for the server while the connection is idle.
type watch struct {
	done  chan struct{} // closed once the read ended
	alive bool          // it ended for Alive and not for the server; written before done closes
}

// New returns a connection that writes requests over nc as s says.
func New(nc net.Conn, s wiredin.H1Stack) *Conn {
	return &Conn{nc: nc, br: bufio.NewReader(nc), stack: s}
}

// Close closes the connection.
func (c *Conn) Close() error { return c.nc.Close() }

// Watch waits, in a goroutine, for the server to close an idle connection or to send something
// unasked, and then calls dead. The holder must call Alive before a request, which ends it, or
// Close.
func (c *Conn) Watch(dead func()) {
	w := &watch{done: make(chan struct{})}
	c.watch = w
	go func() {
		_, err := c.br.Peek(1)
		w.alive = errors.Is(err, os.ErrDeadlineExceeded)
		close(w.done)
		if !w.alive {
			dead()
		}
	}()
}

// Alive reports whether the server has neither closed the connection nor sent anything
// unasked while it sat idle.
func (c *Conn) Alive() bool {
	if w := c.watch; w != nil {
		c.watch = nil
		if c.nc.SetReadDeadline(time.Unix(1, 0)) != nil {
			return false
		}
		<-w.done
		return w.alive && c.nc.SetReadDeadline(time.Time{}) == nil
	}
	if c.nc.SetReadDeadline(time.Now().Add(_alivePeek)) != nil {
		return false
	}
	_, err := c.br.Peek(1)
	if c.nc.SetReadDeadline(time.Time{}) != nil {
		return false
	}
	return errors.Is(err, os.ErrDeadlineExceeded)
}

// RoundTrip sends req and reads the response head. The caller must read the body to EOF
// or close it. A body that reaches EOF on a response that leaves the connection reusable
// calls release, which may be nil; every other ending closes the connection, as does an
// error. Under req.Expect a request that carries Expect: 100-continue holds its body back as
// that says. Cancelling ctx closes the connection, and the error is then ctx.Err(). A failure
// before any response byte arrived wraps wire.ErrConnClosed.
//
// The body of a 101 (Switching Protocols) is a wire.Conn, which holds the connection from then
// on whatever becomes of ctx.
func (c *Conn) RoundTrip(
	ctx context.Context, req *wire.Request, release func(*Conn),
) (*wire.Response, error) {
	if c.stack.Version == wiredin.H1Version10 && req.Body != nil && req.ContentLength < 0 {
		c.nc.Close()
		return nil, errUnknownLength
	}
	if err := ctx.Err(); err != nil {
		c.nc.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, c.fail)
	resp, err := c.roundTrip(ctx, req, stop, release)
	if err != nil {
		stop()
		c.fail()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return resp, nil
}

// finish closes the connection after a response that ends it.
func (c *Conn) finish() {
	if tc, ok := c.nc.(interface{ CloseWrite() error }); ok && c.stack.LastNotifies {
		_ = tc.CloseWrite()
	}
	c.nc.Close()
}

// fail closes the connection of a request without a response.
func (c *Conn) fail() {
	if c.stack.FailNoNotify {
		wire.CloseSocket(c.nc)
	}
	c.nc.Close()
}

func (c *Conn) roundTrip(
	ctx context.Context, req *wire.Request, stop func() bool, release func(*Conn),
) (*wire.Response, error) {
	var src *bodySource
	if req.Body != nil {
		rc, err := req.Body()
		if err != nil {
			return nil, fmt.Errorf("open request body: %w", err)
		}
		defer rc.Close()
		if req.ContentLength != 0 {
			src = &bodySource{r: rc, rest: req.ContentLength, chunked: req.ContentLength < 0}
		}
	}

	var computed [3]wiredin.HeaderField
	head := c.appendHead(c.buf[:0], req, computed[:0])
	waits := src != nil && req.Expect != nil && layout.ExpectsContinue(c.fields)
	if waits {
		if _, err := c.nc.Write(head); err != nil {
			return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, &wire.UnsentError{Err: err})
		}
		resp, err := c.awaitContinue(req.Expect)
		if err != nil {
			return nil, err
		}
		if resp != nil {
			sent := resp.StatusCode < 300 && req.Expect.BodyOnSuccess &&
				c.sendBody(c.buf[:0], 0, src) == nil
			return c.newBody(ctx, resp, req.Method, sent, stop, release)
		}
	}
	sent := true
	var sendErr error // a broken body write, which a response may still answer
	var err error
	if waits {
		err = c.sendBody(c.buf[:0], 0, src)
	} else {
		err = c.send(head, src)
	}
	if err != nil {
		var we *writeError
		switch {
		case !errors.As(err, &we):
			return nil, err
		case !we.afterHead:
			return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, &wire.UnsentError{Err: we.err})
		}
		// Servers answer early and close, so read on.
		sent, sendErr = false, we.err
	}
	resp, err := c.readFinal(false)
	if err == nil {
		resp, err = c.newBody(ctx, resp, req.Method, sent, stop, release)
	}
	if err != nil && sendErr != nil {
		return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, sendErr)
	}
	return resp, err
}
