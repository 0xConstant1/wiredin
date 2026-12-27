package httpc

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"
	"github.com/molecule-man/go-brrr"
)

const (
	// _maxCodings bounds the codings one body may stack; a longer list stays encoded.
	_maxCodings = 5
	// _maxZstdWindow is the window RFC 9659 has zstd decoders over HTTP accept.
	_maxZstdWindow = 8 << 20
)

// _decoders opens a reader for each content coding httpc decodes.
var _decoders = map[string]func(*bufio.Reader) (io.Reader, error){
	"gzip":    newGzipReader,
	"x-gzip":  newGzipReader,
	"deflate": newDeflateReader,
	"br":      newBrotliReader,
	"zstd":    newZstdReader,
}

// decodeResponse has resp's Body decode its Content-Encoding, and drops the headers that
// describe the encoded body. It leaves alone a response without a body, a part of one (206),
// and one with a coding it does not know.
func decodeResponse(method string, resp *Response) {
	switch {
	case method == http.MethodHead,
		resp.StatusCode == http.StatusSwitchingProtocols,
		resp.StatusCode == http.StatusNoContent,
		resp.StatusCode == http.StatusNotModified,
		resp.StatusCode == http.StatusPartialContent:
		return
	}
	codings, ok := contentCodings(resp.Header)
	if !ok || len(codings) == 0 {
		return
	}
	raw, ok := resp.Body.(*body)
	if !ok {
		return
	}
	d := &decodedBody{raw: raw, r: raw}
	for _, coding := range slices.Backward(codings) {
		d.r = &decoder{src: bufio.NewReader(d.r), open: _decoders[coding]}
	}
	resp.Body = d
	resp.Uncompressed = true
	resp.Header = slices.DeleteFunc(resp.Header, func(f Field) bool {
		return strings.EqualFold(f.Name, "Content-Encoding") ||
			strings.EqualFold(f.Name, "Content-Length")
	})
}

// contentCodings returns the codings header lists, in the order they were applied, and
// whether httpc decodes all of them.
func contentCodings(header []Field) ([]string, bool) {
	var codings []string
	for _, f := range header {
		if !strings.EqualFold(f.Name, "Content-Encoding") {
			continue
		}
		for coding := range strings.SplitSeq(f.Value, ",") {
			coding = strings.ToLower(strings.TrimSpace(coding))
			if coding == "" || coding == "identity" {
				continue
			}
			if _, ok := _decoders[coding]; !ok || len(codings) == _maxCodings {
				return nil, false
			}
			codings = append(codings, coding)
		}
	}
	return codings, true
}

// decodedBody is a response body read through its decoders.
type decodedBody struct {
	raw    *body
	r      io.Reader
	err    error // what ended r
	closed atomic.Bool
}

var _ io.ReadCloser = (*decodedBody)(nil)

func (d *decodedBody) Read(p []byte) (int, error) {
	if d.closed.Load() {
		return d.raw.Read(p)
	}
	if d.err != nil {
		return 0, d.err
	}
	n, err := d.r.Read(p)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		// The decoder stops at its own end. The connection is free again, and the trailer
		// there, only at the body's.
		if _, err = io.Copy(io.Discard, d.raw); err == nil {
			err = io.EOF
		}
	}
	if re, ok := errors.AsType[*RequestError](err); ok {
		err = re // raw failed, not the decoder
	} else if !errors.Is(err, io.EOF) {
		err = d.raw.fail(fmt.Errorf("decode response body: %w", err))
	}
	d.err, d.r = err, nil
	return n, err
}

// Close closes the body underneath. The decoders hold only memory.
func (d *decodedBody) Close() error {
	d.closed.Store(true)
	return d.raw.Close()
}

// decoder undoes one coding. It opens on the first Read, so that Do returns before the body
// comes, and an empty body is an empty one in any coding.
type decoder struct {
	src  *bufio.Reader
	open func(*bufio.Reader) (io.Reader, error)
	r    io.Reader
}

func (d *decoder) Read(p []byte) (int, error) {
	if d.r == nil {
		if _, err := d.src.Peek(1); err != nil {
			return 0, err
		}
		r, err := d.open(d.src)
		if err != nil {
			return 0, err
		}
		d.r = r
	}
	return d.r.Read(p)
}

// gzipReader reads the gzip members of a body and ignores what follows them, as browsers do.
type gzipReader struct {
	src *bufio.Reader
	zr  *gzip.Reader
}

func newGzipReader(src *bufio.Reader) (io.Reader, error) {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, err
	}
	zr.Multistream(false)
	return &gzipReader{src: src, zr: zr}, nil
}

func (g *gzipReader) Read(p []byte) (int, error) {
	for {
		n, err := g.zr.Read(p)
		if n > 0 && errors.Is(err, io.EOF) {
			return n, nil // the next Read looks for another member
		}
		if !errors.Is(err, io.EOF) {
			return n, err
		}
		magic, err := g.src.Peek(2)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if string(magic) != "\x1f\x8b" {
			return 0, io.EOF
		}
		if err := g.zr.Reset(g.src); err != nil {
			return 0, err
		}
		g.zr.Multistream(false)
	}
}

// newDeflateReader reads zlib's format, which RFC 9110 calls deflate, or the bare deflate
// data some servers send under that name, as browsers do.
func newDeflateReader(src *bufio.Reader) (io.Reader, error) {
	h, err := src.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(h) == 2 && h[0]&0x0f == 8 && (uint16(h[0])<<8|uint16(h[1]))%31 == 0 {
		return zlib.NewReader(src)
	}
	return flate.NewReader(src), nil
}

func newBrotliReader(src *bufio.Reader) (io.Reader, error) { return brrr.NewReader(src), nil }

func newZstdReader(src *bufio.Reader) (io.Reader, error) {
	// A concurrency of 1 decodes in Read and starts no goroutines, so nothing needs closing.
	return zstd.NewReader(src, zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(_maxZstdWindow))
}
