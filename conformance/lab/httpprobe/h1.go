package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

const (
	_maxHead       = 64 << 10
	_continueAfter = 300 * time.Millisecond
)

var _errBadRequest = errors.New("bad request")

// serveH1 answers HTTP/1.x requests until the client closes, or after a
// response that says Connection: close.
func serveH1(s *session, p probe) {
	br := bufio.NewReader(s.in)
	for {
		head, err := readHead(br)
		if err != nil {
			if len(head) > 0 && !errors.Is(err, io.EOF) {
				s.end("error", err.Error())
				return
			}
			s.endRead(err)
			return
		}
		req := transcript.H1Request{At: s.since(), ServerBytes: s.sent.Load(), Head: string(head)}
		s.last = req.At
		h, err := parseHead(head)
		if err == nil && p.twist == twistStalePost && len(s.rec.Requests) > 0 &&
			(h.method == "POST" || h.path == _stalePath) {
			// A connection gone stale: the client learns only from the close.
			s.rec.Requests = append(s.rec.Requests, req)
			s.end("server", "")
			return
		}
		if err == nil && p.continues && h.expect {
			time.Sleep(_continueAfter)
			_, err = s.write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
		}
		if err == nil {
			err = readBody(br, h, &req)
		}
		s.rec.Requests = append(s.rec.Requests, req)
		if err != nil {
			s.end("error", err.Error())
			return
		}
		s.rec.Page = s.rec.Page || len(s.rec.Requests) == 1 && isPage(h.path)
		ctype, body := response(s.rec.SNI, h.path)
		closing := p.closeEach || h.close || s.rec.Page
		var resp bytes.Buffer
		fmt.Fprintf(&resp, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n", ctype, len(body))
		if closing {
			resp.WriteString("Connection: close\r\n")
		}
		resp.WriteString("\r\n")
		resp.Write(body)
		if p.slow > 0 && !s.rec.Page {
			select {
			case <-time.After(p.slow):
			case <-s.ctx.Done():
			}
		}
		if _, err := s.write(resp.Bytes()); err != nil {
			s.endRead(err)
			return
		}
		if p.twist == twistDrop && !closing {
			time.Sleep(time.Second)
			s.hangUp()
			_, err := io.Copy(io.Discard, br)
			if err == nil {
				err = io.EOF
			}
			s.endRead(err)
			return
		}
		if closing {
			s.end("server", "")
			s.tc.Close() // with close_notify, as servers end such responses
			return
		}
	}
}

// readHead reads a request line and headers, through the empty line,
// exactly as sent but for empty lines ahead of the request line.
func readHead(br *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := readLine(br, &head)
		switch {
		case err != nil:
			return head, err
		case !blank(line):
		case len(head) == len(line):
			head = head[:0]
		default:
			return head, nil
		}
	}
}

// readTrailers reads a chunked body's trailer lines through the empty line.
func readTrailers(br *bufio.Reader) error {
	var trailers []byte
	for {
		line, err := readLine(br, &trailers)
		if err != nil || blank(line) {
			return err
		}
	}
}

// readLine appends one line to buf and returns it.
func readLine(br *bufio.Reader, buf *[]byte) ([]byte, error) {
	start := len(*buf)
	for {
		part, err := br.ReadSlice('\n')
		*buf = append(*buf, part...)
		switch {
		case len(*buf) > _maxHead:
			return nil, fmt.Errorf("%w: over %d octets", _errBadRequest, _maxHead)
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		}
		return (*buf)[start:], err
	}
}

func blank(line []byte) bool { return string(line) == "\r\n" || string(line) == "\n" }

type h1Head struct {
	method  string
	path    string
	length  int64 // -1: none given
	chunked bool
	close   bool
	expect  bool // Expect: 100-continue
}

func parseHead(head []byte) (h1Head, error) {
	lines := strings.Split(strings.TrimRight(string(head), "\r\n"), "\n")
	fields := strings.Fields(lines[0])
	if len(fields) != 3 {
		return h1Head{}, fmt.Errorf("%w: request line %q", _errBadRequest, lines[0])
	}
	h := h1Head{method: fields[0], path: fields[1], length: -1, close: fields[2] == "HTTP/1.0"}
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		if !ok {
			return h, fmt.Errorf("%w: header line %q", _errBadRequest, line)
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "content-length":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				return h, fmt.Errorf("%w: content-length %q", _errBadRequest, value)
			}
			h.length = n
		case "expect":
			h.expect = strings.EqualFold(value, "100-continue")
		case "transfer-encoding":
			h.chunked = strings.HasSuffix(strings.ToLower(value), "chunked")
		case "connection":
			switch strings.ToLower(value) {
			case "close":
				h.close = true
			case "keep-alive":
				h.close = false
			}
		}
	}
	return h, nil
}

// readBody reads the request body as the head frames it, noting the
// framing and, for chunked bodies, each chunk's size.
func readBody(br *bufio.Reader, h h1Head, req *transcript.H1Request) error {
	switch {
	case h.chunked:
		req.Body = "chunked"
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return fmt.Errorf("chunk size: %w", err)
			}
			sizeHex, _, _ := strings.Cut(strings.TrimSpace(line), ";")
			size, err := strconv.ParseInt(sizeHex, 16, 64)
			if err != nil || size < 0 {
				return fmt.Errorf("%w: chunk size %q", _errBadRequest, line)
			}
			if size == 0 {
				if err := readTrailers(br); err != nil {
					return fmt.Errorf("trailers: %w", err)
				}
				return nil
			}
			req.Chunks = append(req.Chunks, int(size))
			req.BodyLen += size
			if _, err := io.CopyN(io.Discard, br, size); err != nil {
				return fmt.Errorf("chunk: %w", err)
			}
			if _, err := br.ReadString('\n'); err != nil {
				return fmt.Errorf("chunk end: %w", err)
			}
		}
	case h.length > 0:
		req.Body, req.BodyLen = "length", h.length
		if _, err := io.CopyN(io.Discard, br, h.length); err != nil {
			return fmt.Errorf("body: %w", err)
		}
	}
	return nil
}
