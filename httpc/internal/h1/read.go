package h1

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http/httputil"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// _maxHeadBytes caps a response head, the 1xx heads before it included, and a trailer.
const _maxHeadBytes = 1 << 20

var errHeadTooLarge = errors.New("response head is larger than 1 MiB")

// framing is how a response body ends (RFC 9112 6.3).
type framing int

const (
	framedNone framing = iota
	framedLength
	framedChunked
	framedClose
)

// readFinal reads response heads up to the final one, or up to a 100 (Continue) when that is
// what the caller waits for.
func (c *Conn) readFinal(continues bool) (*wire.Response, error) {
	if _, err := c.br.Peek(1); err != nil {
		return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, err)
	}
	lr := lineReader{br: c.br, left: _maxHeadBytes}
	for {
		resp, err := readHead(&lr)
		switch {
		case err != nil:
			return nil, fmt.Errorf("read response head: %w", err)
		case resp.StatusCode >= 200, resp.StatusCode == 101,
			resp.StatusCode == 100 && continues:
			return resp, nil
		}
	}
}

// awaitContinue waits, for as long as e says, for the server's answer to a head that carries
// Expect: 100-continue. It returns the final response when that is the answer, and nil for a
// 100 (Continue) or none.
func (c *Conn) awaitContinue(e *wiredin.ExpectPolicy) (*wire.Response, error) {
	if e.Timeout > 0 {
		if err := c.nc.SetReadDeadline(time.Now().Add(e.Timeout)); err != nil {
			return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, err)
		}
		_, err := c.br.Peek(1)
		// The deadline bounds the wait for the answer to begin, not its reading.
		if err := c.nc.SetReadDeadline(time.Time{}); err != nil {
			return nil, fmt.Errorf("%w: %w", wire.ErrConnClosed, err)
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, nil
		}
	}
	resp, err := c.readFinal(true)
	if err != nil || resp.StatusCode == 100 {
		return nil, err
	}
	return resp, nil
}

// newBody wraps the body of resp, whose head was read. sent reports that the whole request
// went out; a response to a partial one leaves the connection unusable.
func (c *Conn) newBody(
	ctx context.Context, resp *wire.Response, method string, sent bool, stop func() bool,
	release func(*Conn),
) (*wire.Response, error) {
	if resp.StatusCode == 101 {
		// The connection is the caller's now, and ctx is done with it.
		if !stop() {
			return nil, ctx.Err()
		}
		resp.Body = &upgraded{c: c}
		return resp, nil
	}
	kind, length, framedOK, err := frame(method, resp)
	if err != nil {
		return nil, err
	}
	b := &body{
		c:       c,
		ctx:     ctx,
		stop:    stop,
		release: release,
		resp:    resp,
		reusable: sent && framedOK && c.stack.Version == wiredin.H1Version11 &&
			resp.Proto == wire.ProtoHTTP11 &&
			!layout.HasToken(c.fields, "Connection", "close") &&
			!layout.HasToken(resp.Header, "Connection", "close"),
	}
	resp.Body = b
	switch kind {
	case framedNone:
		b.end()
	case framedLength:
		b.r = &lengthReader{r: c.br, left: length}
	case framedChunked:
		b.r, b.chunked = httputil.NewChunkedReader(c.br), true
	case framedClose:
		b.r = c.br
	}
	return resp, nil
}

// frame returns how resp's body ends, its length when framedLength, and whether that
// framing lets the connection carry another request.
func frame(method string, resp *wire.Response) (framing, int64, bool, error) {
	te, hasTE := joined(resp.Header, "Transfer-Encoding")
	switch {
	case method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304:
		return framedNone, 0, true, nil
	case hasTE && resp.Proto == wire.ProtoHTTP11 && lastCodingChunked(te):
		_, hasCL := joined(resp.Header, "Content-Length")
		return framedChunked, 0, !hasCL, nil
	case hasTE:
		// RFC 9112 6.1 and 6.3: a 1.0 message with Transfer-Encoding, or a coding that is
		// not chunked last, is read to the close.
		return framedClose, 0, false, nil
	}
	n, ok, err := contentLength(resp.Header)
	switch {
	case err != nil:
		return 0, 0, false, err
	case !ok:
		return framedClose, 0, false, nil
	case n == 0:
		return framedNone, 0, true, nil
	}
	return framedLength, n, true, nil
}

func lastCodingChunked(te string) bool {
	last := te[strings.LastIndexByte(te, ',')+1:]
	return strings.EqualFold(strings.Trim(last, " \t"), "chunked")
}

// contentLength parses every Content-Length value; they must agree.
func contentLength(h []wiredin.HeaderField) (int64, bool, error) {
	var n int64 = -1
	for _, f := range h {
		if !strings.EqualFold(f.Name, "Content-Length") {
			continue
		}
		for v := range strings.SplitSeq(f.Value, ",") {
			v = strings.Trim(v, " \t")
			m, err := strconv.ParseInt(v, 10, 64)
			if err != nil || !isDigits(v) || n >= 0 && m != n {
				return 0, false, fmt.Errorf("bad Content-Length %q", f.Value)
			}
			n = m
		}
	}
	return n, n >= 0, nil
}

// joined returns the values of every field named name, joined by commas.
func joined(h []wiredin.HeaderField, name string) (string, bool) {
	var s string
	found := false
	for _, f := range h {
		if !strings.EqualFold(f.Name, name) {
			continue
		}
		if found {
			s += ","
		}
		s, found = s+f.Value, true
	}
	return s, found
}

func isDigits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// readHead reads one status line and its fields.
func readHead(lr *lineReader) (*wire.Response, error) {
	line, err := lr.line()
	if err != nil {
		return nil, err
	}
	resp, err := parseStatusLine(line)
	if err != nil {
		return nil, err
	}
	if resp.Header, err = readFields(lr); err != nil {
		return nil, err
	}
	return resp, nil
}

func parseStatusLine(line string) (*wire.Response, error) {
	if len(line) < len("HTTP/1.1 200") || line[8] != ' ' || !isDigits(line[9:12]) ||
		len(line) > 12 && line[12] != ' ' {
		return nil, fmt.Errorf("malformed status line %q", line)
	}
	var proto wire.Proto
	switch line[:8] {
	case "HTTP/1.1":
		proto = wire.ProtoHTTP11
	case "HTTP/1.0":
		proto = wire.ProtoHTTP10
	default:
		return nil, fmt.Errorf("unsupported protocol in status line %q", line)
	}
	code, _ := strconv.Atoi(line[9:12])
	if code < 100 {
		return nil, fmt.Errorf("malformed status line %q", line)
	}
	resp := &wire.Response{StatusCode: code, Proto: proto}
	if len(line) > 12 {
		resp.Reason = line[13:]
	}
	return resp, nil
}

// readFields reads header or trailer fields up to the empty line, in order and case.
func readFields(lr *lineReader) ([]wiredin.HeaderField, error) {
	var h []wiredin.HeaderField
	for {
		line, err := lr.line()
		switch {
		case err != nil:
			return nil, err
		case line == "":
			return h, nil
		case line[0] == ' ' || line[0] == '\t':
			// An obsolete line folding (RFC 9112 5.2) continues the last field.
			if len(h) == 0 {
				return nil, fmt.Errorf("continuation line %q has no field", line)
			}
			h[len(h)-1].Value += " " + strings.Trim(line, " \t")
			continue
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 || strings.ContainsAny(line[:i], " \t") {
			return nil, fmt.Errorf("malformed field line %q", line)
		}
		h = append(h, wiredin.HeaderField{Name: line[:i], Value: strings.Trim(line[i+1:], " \t")})
	}
}

// lineReader reads CRLF- or LF-ended lines, at most left bytes in all.
type lineReader struct {
	br   *bufio.Reader
	left int
}

func (lr *lineReader) line() (string, error) {
	var long []byte
	for {
		frag, err := lr.br.ReadSlice('\n')
		if lr.left -= len(frag); lr.left < 0 {
			return "", errHeadTooLarge
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			long = append(long, frag...)
			continue
		}
		if errors.Is(err, io.EOF) {
			return "", io.ErrUnexpectedEOF
		}
		if err != nil {
			return "", err
		}
		if long != nil {
			frag = append(long, frag...)
		}
		frag = frag[:len(frag)-1]
		if n := len(frag); n > 0 && frag[n-1] == '\r' {
			frag = frag[:n-1]
		}
		return string(frag), nil
	}
}

// lengthReader reads a body of known length. It returns io.EOF with the last byte, so a
// caller that reads exactly the length still releases the connection.
type lengthReader struct {
	r    io.Reader
	left int64
}

func (l *lengthReader) Read(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	switch {
	case l.left == 0:
		return n, io.EOF
	case errors.Is(err, io.EOF):
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

// body is a response body. It owns the connection until it ends: at EOF on a reusable
// response it calls release, and every other ending closes the connection. Close may run
// during a Read, so the first to set over ends the response, and only it.
type body struct {
	c        *Conn
	r        io.Reader
	chunked  bool
	reusable bool
	ctx      context.Context
	stop     func() bool // stops the cancellation that closes the connection
	release  func(*Conn)
	resp     *wire.Response
	err      error       // Read's: io.EOF, or why the body failed
	over     atomic.Bool // the body ended, or Close came first
	closed   atomic.Bool
}

var _ io.ReadCloser = (*body)(nil)

func (b *body) Read(p []byte) (int, error) {
	switch {
	case b.closed.Load():
		return 0, wire.ErrBodyClosed
	case b.err != nil:
		return 0, b.err
	}
	n, err := b.r.Read(p)
	switch {
	case errors.Is(err, io.EOF):
		err = b.end()
	case err != nil:
		err = b.fail(err)
	}
	return n, err
}

// end finishes a body that arrived whole: it reads a chunked body's trailer, then hands
// the connection back or closes it.
func (b *body) end() error {
	if b.chunked {
		lr := lineReader{br: b.c.br, left: _maxHeadBytes}
		tr, err := readFields(&lr)
		if err != nil {
			return b.fail(fmt.Errorf("read trailer: %w", err))
		}
		b.resp.Trailer = tr
	}
	if !b.over.CompareAndSwap(false, true) {
		b.err = wire.ErrBodyClosed
		return b.err
	}
	b.err = io.EOF
	switch {
	case !b.stop() || !b.reusable:
		b.c.finish()
	case b.release != nil:
		b.release(b.c)
	}
	return io.EOF
}

func (b *body) fail(err error) error {
	if !b.over.CompareAndSwap(false, true) {
		b.err = wire.ErrBodyClosed // Close broke the Read off
		return b.err
	}
	b.stop()
	b.c.nc.Close()
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	b.err = err
	return err
}

// upgraded is a connection that speaks another protocol since a 101 (Switching Protocols).
type upgraded struct{ c *Conn }

var _ wire.Conn = (*upgraded)(nil)

func (u *upgraded) Read(p []byte) (int, error)      { return u.c.br.Read(p) }
func (u *upgraded) Write(p []byte) (int, error)     { return u.c.nc.Write(p) }
func (u *upgraded) WriteLast(p []byte) (int, error) { return u.c.nc.Write(p) }
func (u *upgraded) Close() error                    { return u.c.nc.Close() }

func (u *upgraded) WritePieces(p []byte, cuts []int, _ bool) error {
	for _, n := range cuts {
		if _, err := u.c.nc.Write(p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	if len(p) == 0 {
		return nil
	}
	_, err := u.c.nc.Write(p)
	return err
}

// Close closes the connection unless the body already ended.
func (b *body) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	if b.over.CompareAndSwap(false, true) {
		b.stop()
		b.c.nc.Close()
	}
	return nil
}
