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
}

// New returns a connection that writes requests over nc as s says.
func New(nc net.Conn, s wiredin.H1Stack) *Conn {
	return &Conn{nc: nc, br: bufio.NewReader(nc), stack: s}
}

// Close closes the connection.
func (c *Conn) Close() error { return c.nc.Close() }

// Alive reports whether the server has neither closed the connection nor sent anything
// unasked while it sat idle.
func (c *Conn) Alive() bool {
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
// error. Cancelling ctx closes the connection, and the error is then ctx.Err(). A failure
// before any response byte arrived wraps wire.ErrConnClosed.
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
	stop := context.AfterFunc(ctx, func() { c.nc.Close() })
	resp, err := c.roundTrip(ctx, req, stop, release)
	if err != nil {
		stop()
		c.nc.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return resp, nil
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

	var computed [2]wiredin.HeaderField
	head := c.appendHead(c.buf[:0], req, computed[:0])
	sent := true
	var sendErr error // a broken body write, which a response may still answer
	if err := c.send(head, src); err != nil {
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
	resp, err := c.readResponse(ctx, req.Method, sent, stop, release)
	if err != nil && sendErr != nil {
		return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, sendErr)
	}
	return resp, err
}
