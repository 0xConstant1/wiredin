package h1

import (
	"errors"
	"io"
	"strconv"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/layout"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// writeError is a socket write that failed; afterHead reports that the head went out first.
type writeError struct {
	err       error
	afterHead bool
}

func (e *writeError) Error() string { return "write request: " + e.err.Error() }
func (e *writeError) Unwrap() error { return e.err }

// appendHead lays out req's head in the stack's order and appends it to b. It grows b, and
// keeps it in c.buf, to also hold the largest body write that follows.
func (c *Conn) appendHead(
	b []byte, req *wire.Request, computed []wiredin.HeaderField,
) []byte {
	if req.Authority != "" {
		computed = append(computed, wiredin.HeaderField{Name: "Host", Value: req.Authority})
	}
	switch {
	case req.Body != nil && req.ContentLength >= 0:
		computed = append(computed, wiredin.HeaderField{
			Name: "Content-Length", Value: strconv.FormatInt(req.ContentLength, 10),
		})
	case req.Body != nil:
		computed = append(computed,
			wiredin.HeaderField{Name: "Transfer-Encoding", Value: "chunked"})
	case expectsBody(req.Method):
		computed = append(computed, wiredin.HeaderField{Name: "Content-Length", Value: "0"})
	}
	c.fields = layout.Merge(c.fields[:0], c.stack.Headers, req.Header, computed)

	path := req.Path
	if path == "" {
		path = "/"
	}
	version := " HTTP/1.1\r\n"
	if c.stack.Version == wiredin.H1Version10 {
		version = " HTTP/1.0\r\n"
	}
	n := len(req.Method) + 1 + len(path) + len(version) + len("\r\n")
	for _, f := range c.fields {
		n += len(f.Name) + len(": ") + len(f.Value) + len("\r\n")
	}
	if req.Body != nil {
		n += _maxBodyWrite + _chunkOverhead
	}
	if cap(b) < n {
		b = make([]byte, 0, n)
	}
	b = append(b, req.Method...)
	b = append(b, ' ')
	b = append(b, path...)
	b = append(b, version...)
	for _, f := range c.fields {
		b = append(b, f.Name...)
		b = append(b, ": "...)
		b = append(b, f.Value...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "\r\n"...)
	c.buf = b[:0]
	return b
}

// expectsBody reports whether a request with no body still states its length as 0, as
// .NET, Python and Go do for these methods.
func expectsBody(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH"
}

// send writes head and the body per the stack's BodyWrite: each write carries at most
// _maxBodyWrite body bytes, the first one the head too unless BodyApart flushes it alone.
// A socket failure is a *writeError; any other error is the body's.
func (c *Conn) send(head []byte, src *bodySource) error {
	if src == nil {
		if _, err := c.nc.Write(head); err != nil {
			return &writeError{err: err}
		}
		return nil
	}
	b, headSent := head, false
	if c.stack.BodyWrite == wiredin.BodyApart {
		if _, err := c.nc.Write(b); err != nil {
			return &writeError{err: err}
		}
		b, headSent = c.buf[:0], true
	}
	for {
		var done bool
		var err error
		b, done, err = src.appendNext(b)
		if err != nil {
			return err
		}
		if _, err := c.nc.Write(b); err != nil {
			return &writeError{err: err, afterHead: headSent}
		}
		if done {
			return nil
		}
		b, headSent = c.buf[:0], true
	}
}

// bodySource frames a request body into socket writes.
type bodySource struct {
	r       io.Reader
	rest    int64 // bytes still to send when the length is known
	chunked bool
}

var errShortBody = errors.New("request body is shorter than its ContentLength")

// appendNext appends one Read of the body to b, framed as a chunk when chunked, and
// reports whether the body is done. A known length ends once that many bytes went out.
func (s *bodySource) appendNext(b []byte) ([]byte, bool, error) {
	want := _maxBodyWrite
	if !s.chunked && s.rest < int64(want) {
		want = int(s.rest)
	}
	start := len(b)
	if s.chunked {
		start += len("4000\r\n")
	}
	p := b[start : start+want]
	n, err := s.r.Read(p)
	for n == 0 && err == nil {
		n, err = s.r.Read(p)
	}
	eof := errors.Is(err, io.EOF)
	if err != nil && !eof {
		return b, false, err
	}
	if !s.chunked {
		s.rest -= int64(n)
		if eof && s.rest > 0 {
			return b, false, errShortBody
		}
		return b[:start+n], s.rest == 0, nil
	}
	if n > 0 {
		b = strconv.AppendUint(b, uint64(n), 16)
		b = append(b, "\r\n"...)
		b = append(b, p[:n]...)
		b = append(b, "\r\n"...)
	}
	if eof {
		b = append(b, "0\r\n\r\n"...)
	}
	return b, eof, nil
}
