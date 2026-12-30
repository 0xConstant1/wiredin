package h1

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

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
	if e := req.Expect; e != nil && e.Above > 0 && c.stack.Version == wiredin.H1Version11 &&
		req.Body != nil && (req.ContentLength < 0 || req.ContentLength > e.Above) {
		computed = append(computed, wiredin.HeaderField{Name: "Expect", Value: "100-continue"})
	}
	if req.Traceparent != "" {
		computed = append(computed, wiredin.HeaderField{Name: "Traceparent", Value: req.Traceparent})
	}
	headers := c.stack.Headers
	if t := req.Tunnel; t != nil {
		headers, computed = t.Headers, append(computed, t.Computed...)
	} else if len(c.stack.BodyHeaders) > 0 && (req.Body != nil || expectsBody(req.Method)) {
		headers = c.stack.BodyHeaders
	}
	headers = layout.ForScheme(headers, req.Scheme)
	caller := req.Header
	switch c.stack.Case {
	case wiredin.CaseTitle:
		caller = renamed(caller, title)
	case wiredin.CaseTemplate:
		caller = renamed(caller, func(name string) string { return spelled(headers, name) })
	}
	c.fields = layout.Merge(c.fields[:0], headers, caller, computed)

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

// renamed returns fields with their names as rename writes them, copying fields only when a
// name changes.
func renamed(fields []wiredin.HeaderField, rename func(string) string) []wiredin.HeaderField {
	var out []wiredin.HeaderField
	for i, f := range fields {
		t := rename(f.Name)
		if t == f.Name {
			continue
		}
		if out == nil {
			out = slices.Clone(fields)
		}
		out[i].Name = t
	}
	if out == nil {
		return fields
	}
	return out
}

// spelled returns name as t writes it, or name itself when t does not have it.
func spelled(t wiredin.HeaderTemplate, name string) string {
	for _, tf := range t {
		if strings.EqualFold(tf.Name, name) {
			return tf.Name
		}
	}
	return name
}

// title returns name as Python's str.title() writes ASCII: a letter is uppercase at the
// start or after a non-letter, and lowercase after a letter. It returns name itself when
// nothing changes.
func title(name string) string {
	for i := range len(name) {
		if titleCase(name, i) == name[i] {
			continue
		}
		var b strings.Builder
		b.Grow(len(name))
		b.WriteString(name[:i])
		for j := i; j < len(name); j++ {
			b.WriteByte(titleCase(name, j))
		}
		return b.String()
	}
	return name
}

func titleCase(name string, i int) byte {
	c := name[i]
	upper := i == 0 || !isLetter(name[i-1])
	switch {
	case upper && 'a' <= c && c <= 'z':
		return c - 'a' + 'A'
	case !upper && 'A' <= c && c <= 'Z':
		return c - 'A' + 'a'
	}
	return c
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// expectsBody reports whether a request with no body still states its length as 0, as
// .NET, Python and Go do for these methods.
func expectsBody(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH"
}

// send writes head and the body per the stack's BodyWrite: each write carries at most
// _maxBodyWrite body bytes, the first one the head too unless BodyApart flushes it alone, which
// it does not when MergeMax holds both;
// under BodyRecordApart the head and those bytes are records of their own. HeadLines writes the
// head line by line before the body. A socket
// failure is a *writeError; any other error is the body's.
func (c *Conn) send(head []byte, src *bodySource) error {
	if c.stack.HeadLines {
		for line := range bytes.Lines(head) {
			if _, err := c.nc.Write(line); err != nil {
				return &writeError{err: err}
			}
		}
		if src == nil {
			return nil
		}
		return c.sendBody(c.buf[:0], 0, src)
	}
	if src == nil {
		if _, err := c.nc.Write(head); err != nil {
			return &writeError{err: err}
		}
		return nil
	}
	if c.stack.BodyWrite == wiredin.BodyApart {
		if !src.chunked && int64(len(head))+src.rest <= int64(c.stack.MergeMax) {
			return c.sendMerged(head, src)
		}
		if _, err := c.nc.Write(head); err != nil {
			return &writeError{err: err}
		}
		return c.sendBody(c.buf[:0], 0, src)
	}
	return c.sendBody(head, len(head), src)
}

// sendMerged writes head and the whole body, of known length, at once.
func (c *Conn) sendMerged(head []byte, src *bodySource) error {
	b := slices.Grow(head, int(src.rest))[:len(head)+int(src.rest)]
	_, err := io.ReadFull(src.r, b[len(head):])
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errShortBody
	case err != nil:
		return err
	}
	if _, err := c.nc.Write(b); err != nil {
		return &writeError{err: err}
	}
	return nil
}

// sendBody writes the body after b, which holds the head's headLen bytes unless the head went
// out already.
func (c *Conn) sendBody(b []byte, headLen int, src *bodySource) error {
	headSent := headLen == 0
	for {
		var done bool
		var err error
		b, done, err = src.appendNext(b)
		if err != nil {
			return err
		}
		if err := c.write(b, headLen, headSent); err != nil {
			return &writeError{err: err, afterHead: headSent}
		}
		if done {
			return nil
		}
		b, headSent = c.buf[:0], true
	}
}

// write sends b, whose first headLen bytes are the head unless headSent, as one socket
// write: under BodyRecordApart the head and the body in records of their own.
func (c *Conn) write(b []byte, headLen int, headSent bool) error {
	if !headSent && c.stack.BodyWrite == wiredin.BodyRecordApart {
		return wire.WriteRecords(c.nc, b[:headLen], b[headLen:])
	}
	_, err := c.nc.Write(b)
	return err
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
