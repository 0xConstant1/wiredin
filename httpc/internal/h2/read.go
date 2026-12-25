package h2

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	_defaultHeaderTable = 4096 // RFC 9113 6.5.2
	// _defaultMaxHeaderList bounds a response head when our SETTINGS set no
	// MAX_HEADER_LIST_SIZE, as x/net's Transport does.
	_defaultMaxHeaderList = 10 << 20
	_settingLen           = 6
	// _maxRecord is the most octets of one TLS record, which a reader that must tell the
	// frames of a record apart from later ones takes whole.
	_maxRecord = 16 << 10
	// _rejectedWait bounds the wait for the rest of a frame above SETTINGS_MAX_FRAME_SIZE.
	_rejectedWait = 50 * time.Millisecond
)

// reader owns the Framer's read side and the HPACK decoder. It turns frames into inbound
// values in memory of their own, since the Framer reuses its buffer.
type reader struct {
	c       *Conn
	br      *bufio.Reader // what fr reads
	fr      *http2.Framer
	rules   []wiredin.ErrorRule
	dec     *hpack.Decoder
	maxList int64
	// rejected is how many payload octets of a frame too large are still on the wire.
	rejected int

	// The header block being read, which CONTINUATIONs may still extend.
	blockID uint32 // 0 when no block is open
	push    bool   // the block is a PUSH_PROMISE's, decoded only to keep the table
	promise uint32
	end     bool
	fields  []wiredin.HeaderField
	size    int64
	tooBig  bool
	invalid bool
}

// newReader returns a reader whose limits follow our own SETTINGS.
func newReader(c *Conn, s wiredin.H2Stack) *reader {
	table, maxFrame := uint32(_defaultHeaderTable), uint32(_defaultMaxFrame)
	maxList := int64(_defaultMaxHeaderList)
	for _, st := range s.Settings {
		switch st.ID {
		case wiredin.SettingHeaderTableSize:
			table = st.Value
		case wiredin.SettingMaxFrameSize:
			maxFrame = st.Value
		case wiredin.SettingMaxHeaderListSize:
			maxList = int64(st.Value)
		}
	}
	r := &reader{c: c, maxList: maxList, rules: s.GoAway.Rules}
	size := 4 << 10 // bufio's default
	if s.GoAway.ErrorLinger > 0 {
		size = _maxRecord
	}
	r.br = bufio.NewReaderSize(c.nc, size)
	r.fr = http2.NewFramer(nil, r.br)
	r.fr.SetMaxReadFrameSize(maxFrame)
	// x/net's order check rejects the CONTINUATIONs of a PUSH_PROMISE, so next checks.
	r.fr.AllowIllegalReads = true
	r.dec = hpack.NewDecoder(table, r.emit)
	r.dec.SetMaxStringLength(int(min(maxList, math.MaxInt32)))
	return r
}

func (r *reader) run() {
	joined := false
	for {
		early := r.br.Buffered() > 0
		joined = joined && early
		in, err := r.next()
		if err != nil {
			r.c.ioErr <- fmt.Errorf("%w: read: %w", errConnLost, err)
			return
		}
		select {
		case <-r.c.deaf:
			if early {
				continue // it came along with what ended the connection
			}
			r.c.unread = true
			return
		default:
		}
		if in == nil {
			continue
		}
		if r.rejected > 0 && r.c.errorLinger == 0 && !r.c.tooLargeResets {
			// The connection ends whatever this reads, which only decides between a FIN and a
			// reset. A server that stops halfway holds the error up for no longer than this.
			_ = r.c.nc.SetReadDeadline(time.Now().Add(_rejectedWait))
			_, _ = r.br.Discard(r.rejected)
		}
		select {
		case r.c.frames <- arrival{in: in, joined: joined}:
			joined = true
		case <-r.c.deaf:
			r.linger()
			return
		}
		if _, ok := in.(inConnError); ok {
			// Octets left unread would turn the close into a reset, which can cost the server
			// our GOAWAY. The loop closes the socket, which ends this.
			if r.c.errorLinger > 0 {
				r.linger()
			} else {
				_, _ = io.Copy(io.Discard, r.br)
			}
			return
		}
	}
}

// linger waits, under ErrorLinger, for what the server does after a connection error, and has
// the close reset the connection when it sent more.
func (r *reader) linger() {
	if r.c.errorLinger == 0 {
		return
	}
	if _, err := r.br.Discard(r.rejected); err != nil {
		return
	}
	_, _ = r.br.Discard(r.br.Buffered())
	_, err := r.br.ReadByte()
	r.c.unread = err == nil
}

// next reads one frame. It returns nil for frames the machine never sees, and an error
// only when the socket failed.
func (r *reader) next() (inbound, error) {
	fh, err := r.fr.ReadFrameHeader()
	switch {
	case errors.Is(err, http2.ErrFrameTooLarge):
		r.rejected = int(fh.Length)
		cause := wiredin.CauseFrameTooLarge
		if fh.Type == http2.FrameData {
			cause = wiredin.CauseDataTooLarge
		}
		return r.broken(cause, wire.ErrCodeFrameSize, "a frame above SETTINGS_MAX_FRAME_SIZE")
	case err != nil:
		return nil, err
	case r.blockID != 0 && (fh.Type != http2.FrameContinuation || fh.StreamID != r.blockID):
		return inConnError{
			cause:     wiredin.CauseHeaderBlock,
			code:      wire.ErrCodeProtocol,
			reason:    "a header block ended before END_HEADERS",
			inHeaders: true,
		}, nil
	case fh.Type == http2.FrameSettings:
		return r.settings(fh)
	}
	parsed := fh
	if fh.Type == http2.FrameHeaders && fh.StreamID == 0 {
		in, err := r.broken(wiredin.CauseHeadersStreamID, wire.ErrCodeProtocol, "HEADERS on stream 0")
		if in != nil {
			return in, err
		}
		parsed.StreamID = 1 // for the Framer to parse it, so that decode keeps the table
	}
	f, err := r.fr.ReadFrameForHeader(parsed)
	if err != nil {
		return r.frameErr(fh, err)
	}
	switch f := f.(type) {
	case *http2.DataFrame:
		return inData{
			id:     fh.StreamID,
			data:   bytes.Clone(f.Data()),
			length: fh.Length,
			end:    f.StreamEnded(),
		}, nil
	case *http2.HeadersFrame:
		r.startBlock(false, 0, f.StreamEnded())
		return r.decode(fh.StreamID, f.HeaderBlockFragment(), f.HeadersEnded())
	case *http2.PushPromiseFrame:
		r.startBlock(true, f.PromiseID, false)
		return r.decode(fh.StreamID, f.HeaderBlockFragment(), f.HeadersEnded())
	case *http2.ContinuationFrame:
		if r.blockID == 0 {
			return r.broken(wiredin.CauseContinuation, wire.ErrCodeProtocol,
				"a CONTINUATION outside a header block")
		}
		return r.decode(fh.StreamID, f.HeaderBlockFragment(), f.HeadersEnded())
	case *http2.WindowUpdateFrame:
		return inWindowUpdate{id: fh.StreamID, increment: f.Increment}, nil
	case *http2.PingFrame:
		return inPing{ack: f.IsAck(), data: f.Data}, nil
	case *http2.RSTStreamFrame:
		return inRSTStream{id: fh.StreamID, code: wire.ErrCode(f.ErrCode)}, nil
	case *http2.GoAwayFrame:
		return inGoAway{
			lastID: f.LastStreamID,
			code:   wire.ErrCode(f.ErrCode),
			debug:  string(f.DebugData()),
		}, nil
	}
	return nil, nil // PRIORITY, PRIORITY_UPDATE and unknown types
}

// frameErr turns what the Framer says about the frame fh heads into an input. It returns an
// error only when the socket failed.
func (r *reader) frameErr(fh http2.FrameHeader, err error) (inbound, error) {
	if se, ok := errors.AsType[http2.StreamError](err); ok {
		in := inStreamError{id: se.StreamID, code: wire.ErrCode(se.Code)}
		if fh.Type == http2.FrameWindowUpdate {
			in.cause = wiredin.CauseStreamWindowIncrement
		}
		return in, nil
	}
	ce, ok := errors.AsType[http2.ConnectionError](err)
	if !ok {
		return nil, err
	}
	reason := "a malformed frame"
	if d := r.fr.ErrorDetail(); d != nil {
		reason = d.Error()
	}
	in, err := r.broken(frameCause(fh, ce), wire.ErrCode(ce), reason)
	return onStream(in, fh.StreamID), err
}

// onStream names the stream of in's frame when in is an error over the frame as a whole.
func onStream(in inbound, id uint32) inbound {
	e, ok := in.(inConnError)
	if !ok {
		return in
	}
	switch e.cause {
	case wiredin.CauseSettingsStreamID, wiredin.CausePingStreamID:
		e.stream = id
	}
	return e
}

// frameCause is the cause of a frame the Framer rejected.
func frameCause(fh http2.FrameHeader, ce http2.ConnectionError) wiredin.ConnErrorCause {
	size := http2.ErrCode(ce) == http2.ErrCodeFrameSize
	switch {
	case size && fh.Type == http2.FramePing:
		return wiredin.CausePingSize
	case size:
		return wiredin.CauseFrameSize
	case fh.Type == http2.FrameData && fh.StreamID == 0:
		return wiredin.CauseDataStreamID
	case fh.Type == http2.FrameData:
		return wiredin.CausePadding
	case fh.Type == http2.FramePing:
		return wiredin.CausePingStreamID
	case fh.Type == http2.FrameWindowUpdate:
		return wiredin.CauseWindowIncrement
	case fh.Type == http2.FrameContinuation:
		return wiredin.CauseContinuation
	}
	return wiredin.CauseMalformedFrame
}

// broken reports a rule the server broke, or nil when the stack ignores it.
func (r *reader) broken(
	cause wiredin.ConnErrorCause, code wire.ErrCode, reason string,
) (inbound, error) {
	if ruleFor(r.rules, cause).Action == wiredin.RuleIgnore {
		return nil, nil
	}
	return inConnError{cause: cause, code: code, reason: reason}, nil
}

// settings reads the payload of a SETTINGS frame. x/net's Framer would reject a window above
// 2^31-1 with the settings beside it, where some clients ignore just the one.
func (r *reader) settings(fh http2.FrameHeader) (inbound, error) {
	p := make([]byte, fh.Length)
	if _, err := io.ReadFull(r.br, p); err != nil {
		return nil, err
	}
	in := inSettings{ack: fh.Flags.Has(http2.FlagSettingsAck)}
	switch {
	case in.ack && len(p) > 0:
		return r.broken(wiredin.CauseFrameSize, wire.ErrCodeFrameSize, "a SETTINGS ACK with a payload")
	case fh.StreamID != 0:
		in, err := r.broken(wiredin.CauseSettingsStreamID, wire.ErrCodeProtocol,
			"SETTINGS on a stream")
		return onStream(in, fh.StreamID), err
	case len(p)%_settingLen != 0:
		return r.broken(wiredin.CauseFrameSize, wire.ErrCodeFrameSize,
			"a SETTINGS payload that is not a multiple of 6")
	}
	for ; len(p) > 0; p = p[_settingLen:] {
		in.settings = append(in.settings, wiredin.H2Setting{
			ID:    wiredin.H2SettingID(binary.BigEndian.Uint16(p)),
			Value: binary.BigEndian.Uint32(p[2:]),
		})
	}
	return in, nil
}

func (r *reader) startBlock(push bool, promise uint32, end bool) {
	r.push, r.promise, r.end = push, promise, end
	r.fields, r.size, r.tooBig, r.invalid = nil, 0, false, false
	r.dec.SetEmitEnabled(!push)
}

// decode feeds one fragment of a header block to the decoder, and returns the block once
// its last fragment arrived. A block over our MAX_HEADER_LIST_SIZE, or with a field that
// is not lowercase and valid, is a stream error (RFC 9113 8.2); it is still decoded whole,
// so that the decoder's table stays in step with the server's encoder.
func (r *reader) decode(id uint32, fragment []byte, last bool) (inbound, error) {
	if _, err := r.dec.Write(fragment); err != nil {
		return r.compressionError(hpackCause(err), err), nil
	}
	if !last {
		r.blockID = id
		return nil, nil
	}
	r.blockID = 0
	if err := r.dec.Close(); err != nil {
		return r.compressionError(wiredin.CauseHPACKTruncated, err), nil
	}
	switch {
	case id == 0:
		return nil, nil
	case r.push:
		return inPushPromise{id: id, promised: r.promise}, nil
	case r.tooBig || r.invalid:
		return inStreamError{id: id, code: wire.ErrCodeProtocol}, nil
	}
	return inHeaders{id: id, fields: r.fields, end: r.end}, nil
}

func (r *reader) compressionError(cause wiredin.ConnErrorCause, err error) inbound {
	return inConnError{
		cause: cause, code: wire.ErrCodeCompression, reason: err.Error(), inHeaders: !r.push,
	}
}

// hpackCause is the cause of an error from the decoder's Write. The decoder exports a type
// for a bad index only.
func hpackCause(err error) wiredin.ConnErrorCause {
	if de, ok := errors.AsType[hpack.DecodingError](err); ok {
		if _, ok := de.Err.(hpack.InvalidIndexError); ok {
			return wiredin.CauseHPACKIndex
		}
		if strings.Contains(de.Err.Error(), "table size update too large") {
			return wiredin.CauseHPACKTableSize
		}
	}
	return wiredin.CauseCompression
}

func (r *reader) emit(f hpack.HeaderField) {
	if r.size += int64(f.Size()); r.size > r.maxList {
		r.tooBig = true
		r.dec.SetEmitEnabled(false)
		return
	}
	if !validField(f) {
		r.invalid = true
	}
	r.fields = append(r.fields, wiredin.HeaderField{Name: f.Name, Value: f.Value})
}

func validField(f hpack.HeaderField) bool {
	name := strings.TrimPrefix(f.Name, ":")
	if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(f.Value) {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return 'A' <= r && r <= 'Z' })
}
