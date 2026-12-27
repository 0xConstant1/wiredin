package ws

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/flate"
)

const (
	_window = 1 << 15 // DEFLATE's
	// _level compresses short messages to the octets zlib, which the browsers use, makes of
	// them, but for a few.
	_level = flate.BestCompression
	// _tail ends a sync flush, and is left out of a message (RFC 7692 7.2.1).
	_tail = "\x00\x00\xff\xff"
	// _finalBlock follows the tail when a message is read, so that the reader finds an end.
	_finalBlock = "\x01\x00\x00\xff\xff"
)

// Deflate is permessage-deflate as the server accepted it (RFC 7692).
type Deflate struct {
	ClientNoTakeover bool // each message we send is compressed on its own
	ServerNoTakeover bool
	ClientWindow     int // the most octets back our compressor may refer to
}

var errExtension = errors.New("the server accepted an extension the client did not offer")

// ParseDeflate reads the Sec-WebSocket-Extensions values of the server's answer to an offer of
// the client's, and returns nil when the server accepted none. A client_max_window_bits is
// taken from a server that was not offered it, as Firefox did.
func ParseDeflate(offer, answer string) (*Deflate, error) {
	if strings.Trim(answer, " \t") == "" {
		return nil, nil
	}
	offered := false
	for ext := range strings.SplitSeq(offer, ",") {
		name, _, _ := strings.Cut(ext, ";")
		offered = offered || token(name) == "permessage-deflate"
	}
	params := strings.Split(answer, ";")
	if !offered || strings.Contains(answer, ",") || token(params[0]) != "permessage-deflate" {
		return nil, fmt.Errorf("%w: %q", errExtension, answer)
	}
	d := &Deflate{ClientWindow: _window}
	seen := make(map[string]bool)
	for _, p := range params[1:] {
		name, value, hasValue := strings.Cut(p, "=")
		name = token(name)
		bits, window := windowBits(value)
		ok := !seen[name]
		seen[name] = true
		switch name {
		case "client_no_context_takeover":
			d.ClientNoTakeover, ok = true, ok && !hasValue
		case "server_no_context_takeover":
			d.ServerNoTakeover, ok = true, ok && !hasValue
		case "client_max_window_bits":
			ok = ok && window
			if ok {
				d.ClientWindow = 1 << bits
			}
		case "server_max_window_bits":
			ok = ok && window // ours holds any
		default:
			ok = false
		}
		if !ok {
			return nil, fmt.Errorf("bad permessage-deflate parameter %q", strings.Trim(p, " \t"))
		}
	}
	return d, nil
}

// windowBits reads a window size of 8 to 15 bits, without leading zeros (RFC 7692 7.1.2).
func windowBits(s string) (int, bool) {
	s = strings.Trim(s, " \t")
	if len(s) > 1 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	bits, err := strconv.Atoi(s)
	return bits, err == nil && bits >= 8 && bits <= 15 && s == strconv.Itoa(bits)
}

func token(s string) string { return strings.ToLower(strings.Trim(s, " \t")) }

// compressor compresses the messages the client sends.
type compressor struct {
	d   *Deflate
	out bytes.Buffer
	fw  *flate.Writer
}

func newCompressor(d *Deflate) (*compressor, error) {
	c := &compressor{d: d}
	var err error
	if d.ClientWindow < _window {
		c.fw, err = flate.NewWriterWindow(&c.out, d.ClientWindow)
	} else {
		c.fw, err = flate.NewWriter(&c.out, _level)
	}
	return c, err
}

// add compresses a piece of a message and returns what came out, which is valid until the next
// add. The message ends with its last piece.
func (c *compressor) add(p []byte, last bool) ([]byte, error) {
	c.out.Reset()
	if _, err := c.fw.Write(p); err != nil {
		return nil, err
	}
	if !last {
		return c.out.Bytes(), nil
	}
	if err := c.fw.Flush(); err != nil {
		return nil, err
	}
	if c.d.ClientNoTakeover {
		defer c.fw.Reset(&c.out)
	}
	return bytes.TrimSuffix(c.out.Bytes(), []byte(_tail)), nil
}

// forget has the next message refer to none before it.
func (c *compressor) forget() { c.fw.Reset(&c.out) }

// decompressor decompresses the messages the server sends.
type decompressor struct {
	d      *Deflate
	fr     io.ReadCloser
	window []byte // the last octets decompressed, which the next may refer to
}

// message decompresses one message, of at most limit octets when limit is not 0. It takes p,
// whose spare capacity it may write to.
func (d *decompressor) message(p []byte, limit int64) ([]byte, error) {
	if d.d.ServerNoTakeover {
		d.window = d.window[:0]
	}
	const end = _tail + _finalBlock
	src := bytes.NewReader(append(p, end...))
	out := []byte{}
	// A block with BFINAL ends what the reader reads, but not the message (RFC 7692 7.2.1).
	for {
		if d.fr == nil {
			d.fr = flate.NewReaderDict(src, d.window)
		} else if err := d.fr.(flate.Resetter).Reset(src, d.window); err != nil {
			return nil, err
		}
		r := io.Reader(d.fr)
		if limit > 0 {
			r = io.LimitReader(r, limit-int64(len(out))+1)
		}
		part, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		if len(out) == 0 {
			out = part
		} else {
			out = append(out, part...)
		}
		if limit > 0 && int64(len(out)) > limit {
			return nil, ErrTooBig
		}
		ended := src.Len() == 0 || src.Len() == len(end)
		if !ended || !d.d.ServerNoTakeover {
			d.window = append(d.window, part...)
			if n := len(d.window); n > _window {
				d.window = append(d.window[:0], d.window[n-_window:]...)
			}
		}
		if ended {
			return out, nil
		}
	}
}
