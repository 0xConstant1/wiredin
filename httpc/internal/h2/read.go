package h2

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"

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
)

// reader owns the Framer's read side and the HPACK decoder. It turns frames into inbound
// values in memory of their own, since the Framer reuses its buffer.
type reader struct {
	c       *Conn
	fr      *http2.Framer
	dec     *hpack.Decoder
	maxList int64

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
	r := &reader{c: c, maxList: maxList}
	r.fr = http2.NewFramer(nil, bufio.NewReader(c.nc))
	r.fr.SetMaxReadFrameSize(maxFrame)
	// x/net's order check rejects the CONTINUATIONs of a PUSH_PROMISE, so next checks.
	r.fr.AllowIllegalReads = true
	r.dec = hpack.NewDecoder(table, r.emit)
	r.dec.SetMaxStringLength(int(min(maxList, math.MaxInt32)))
	return r
}

func (r *reader) run() {
	for {
		in, err := r.next()
		if err != nil {
			r.c.ioErr <- fmt.Errorf("%w: read: %w", errConnLost, err)
			return
		}
		if in == nil {
			continue
		}
		select {
		case r.c.frames <- in:
		case <-r.c.looped:
			return
		}
		if _, ok := in.(inConnError); ok {
			return
		}
	}
}

// next reads one frame. It returns nil for frames the machine never sees, and an error
// only when the socket failed.
func (r *reader) next() (inbound, error) {
	f, err := r.fr.ReadFrame()
	if err != nil {
		return r.frameErr(err)
	}
	fh := f.Header()
	if r.blockID != 0 && (fh.Type != http2.FrameContinuation || fh.StreamID != r.blockID) {
		return inConnError{
			cause:  wiredin.CauseHeaderBlock,
			code:   wire.ErrCodeProtocol,
			reason: "a header block ended before END_HEADERS",
		}, nil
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
			return inConnError{
				cause:  wiredin.CauseHeaderBlock,
				code:   wire.ErrCodeProtocol,
				reason: "a CONTINUATION outside a header block",
			}, nil
		}
		return r.decode(fh.StreamID, f.HeaderBlockFragment(), f.HeadersEnded())
	case *http2.SettingsFrame:
		in := inSettings{ack: f.IsAck()}
		_ = f.ForeachSetting(func(s http2.Setting) error {
			in.settings = append(in.settings, wiredin.H2Setting{
				ID:    wiredin.H2SettingID(s.ID),
				Value: s.Val,
			})
			return nil
		})
		return in, nil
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

func (r *reader) frameErr(err error) (inbound, error) {
	var ce http2.ConnectionError
	var se http2.StreamError
	switch {
	case errors.Is(err, http2.ErrFrameTooLarge):
		return inConnError{
			cause:  wiredin.CauseFrameTooLarge,
			code:   wire.ErrCodeFrameSize,
			reason: "a frame above SETTINGS_MAX_FRAME_SIZE",
		}, nil
	case errors.As(err, &ce):
		reason := "a malformed frame"
		if d := r.fr.ErrorDetail(); d != nil {
			reason = d.Error()
		}
		return inConnError{cause: frameCause(ce), code: wire.ErrCode(ce), reason: reason}, nil
	case errors.As(err, &se):
		return inStreamError{id: se.StreamID, code: wire.ErrCode(se.Code)}, nil
	}
	return nil, err
}

// frameCause is the cause of a frame x/net's Framer rejected: FRAME_SIZE_ERROR for a length
// its type forbids, FLOW_CONTROL_ERROR for SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1, and
// PROTOCOL_ERROR for the rest.
func frameCause(ce http2.ConnectionError) wiredin.ConnErrorCause {
	switch http2.ErrCode(ce) {
	case http2.ErrCodeFrameSize:
		return wiredin.CauseFrameSize
	case http2.ErrCodeFlowControl:
		return wiredin.CauseSettings
	}
	return wiredin.CauseMalformedFrame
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
		return inConnError{
			cause: wiredin.CauseCompression, code: wire.ErrCodeCompression, reason: err.Error(),
		}, nil
	}
	if !last {
		r.blockID = id
		return nil, nil
	}
	r.blockID = 0
	if err := r.dec.Close(); err != nil {
		return inConnError{
			cause: wiredin.CauseCompression, code: wire.ErrCodeCompression, reason: err.Error(),
		}, nil
	}
	switch {
	case r.push:
		return inPushPromise{promised: r.promise}, nil
	case r.tooBig || r.invalid:
		return inStreamError{id: id, code: wire.ErrCodeProtocol}, nil
	}
	return inHeaders{id: id, fields: r.fields, end: r.end}, nil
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
