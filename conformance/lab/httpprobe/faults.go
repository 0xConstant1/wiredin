package main

import (
	"bytes"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

const (
	// _faultPrefix paths, on a twistFault port, get the fault the rest of the
	// path names.
	_faultPrefix = "/err/"
	// _faultWait is how long a client has to react to a fault before the
	// probe ends the response, so that one that ignores it moves on.
	_faultWait = time.Second
	// _faultPause separates the response from its fault, so what the client
	// sends for the one (.NET's PING, curl's WINDOW_UPDATEs) is out before it
	// meets the other.
	_faultPause = 50 * time.Millisecond
)

// rawFrame is a frame written as is, whatever RFC 9113 says about it. The
// zero stream is the connection's; onStream puts it on the response's.
type rawFrame struct {
	typ      http2.FrameType
	flags    http2.Flags
	onStream bool
	payload  []byte
}

// _trailer is one literal field, x: y, without indexing.
var _trailer = []byte("\x00\x01x\x01y")

func setting(id, value byte) []byte { return []byte{0, id, value, 0, 0, 0} }

// _faults are the connection errors a server can cause once it has begun a
// response, by path. The names of httpstack.go's ConnErrorCause they belong
// to are in the comments.
var _faults = map[string][]rawFrame{
	// CausePingSize and CauseFrameSize.
	"ping-size":        {{typ: http2.FramePing, payload: make([]byte, 7)}},
	"settings-ack-len": {{typ: http2.FrameSettings, flags: http2.FlagSettingsAck, payload: make([]byte, 6)}},

	// CauseDataTooLarge and CauseFrameTooLarge: no client in the lab raises
	// SETTINGS_MAX_FRAME_SIZE.
	"data-too-large":    {{typ: http2.FrameData, onStream: true, payload: make([]byte, _defaultMaxFrame+1)}},
	"headers-too-large": {{typ: http2.FrameHeaders, flags: http2.FlagHeadersEndHeaders, onStream: true, payload: bigTrailer()}},

	// CauseDataStreamID, CauseHeadersStreamID, CauseSettingsStreamID,
	// CausePingStreamID, CauseWindowIncrement and CausePadding.
	"data-stream-0":      {{typ: http2.FrameData, payload: []byte("ok\n")}},
	"headers-stream-0":   {{typ: http2.FrameHeaders, flags: http2.FlagHeadersEndHeaders, payload: _trailer}},
	"settings-on-stream": {{typ: http2.FrameSettings, onStream: true, payload: setting(3, 0)}},
	"ping-on-stream":     {{typ: http2.FramePing, onStream: true, payload: make([]byte, 8)}},
	"window-zero":        {{typ: http2.FrameWindowUpdate, payload: make([]byte, 4)}},
	"data-padding":       {{typ: http2.FrameData, flags: http2.FlagDataPadded, onStream: true, payload: []byte{200, 0, 0}}},

	// CauseContinuation and CauseHeaderBlock.
	"continuation-alone": {{typ: http2.FrameContinuation, flags: http2.FlagContinuationEndHeaders, onStream: true, payload: _trailer}},
	"headers-cut": {
		{typ: http2.FrameHeaders, flags: http2.FlagHeadersEndStream, onStream: true, payload: _trailer},
		{typ: http2.FramePing, payload: make([]byte, 8)},
	},

	// CauseHPACKIndex, CauseHPACKTableSize and CauseHPACKTruncated: an index past
	// both tables, a table size update past any client's limit, and a value cut
	// short.
	"hpack-index":     {trailers([]byte{0xff, 0xff, 0xff, 0x03})},
	"hpack-size":      {trailers([]byte{0x3f, 0xff, 0xff, 0xff, 0x07})},
	"hpack-truncated": {trailers([]byte("\x00\x01x\x05y"))},

	// CausePushEnabled, CausePushSetting, CauseWindowSetting and
	// CauseFrameSizeSetting: SETTINGS_ENABLE_PUSH 1 (legal only from a client)
	// and 2, an initial window of 2^31 and a frame size below 2^14.
	"settings-push-1":    {{typ: http2.FrameSettings, payload: []byte{0, 2, 0, 0, 0, 1}}},
	"settings-push-2":    {{typ: http2.FrameSettings, payload: []byte{0, 2, 0, 0, 0, 2}}},
	"settings-window":    {{typ: http2.FrameSettings, payload: []byte{0, 4, 0x80, 0, 0, 0}}},
	"settings-max-frame": {{typ: http2.FrameSettings, payload: []byte{0, 5, 0, 0, 0, 1}}},

	// CauseStreamWindowIncrement.
	"stream-window-zero": {{typ: http2.FrameWindowUpdate, onStream: true, payload: make([]byte, 4)}},

	// CauseConnWindow and CauseStreamWindow.
	"window-overflow":        {{typ: http2.FrameWindowUpdate, payload: []byte{0x7f, 0xff, 0xff, 0xff}}},
	"stream-window-overflow": {{typ: http2.FrameWindowUpdate, onStream: true, payload: []byte{0x7f, 0xff, 0xff, 0xff}}},
}

func trailers(block []byte) rawFrame {
	return rawFrame{
		typ: http2.FrameHeaders, flags: http2.FlagHeadersEndHeaders | http2.FlagHeadersEndStream,
		onStream: true, payload: block,
	}
}

// bigTrailer is one valid literal field that fills a frame an octet too
// large: x and a value of n octets, whose length takes three.
func bigTrailer() []byte {
	n := _defaultMaxFrame + 1 - 6
	b := []byte{0, 1, 'x', 0x7f, byte((n-127)&0x7f | 0x80), byte((n - 127) >> 7)}
	return append(b, bytes.Repeat([]byte{'y'}, n)...)
}

// fault is the frames st's path asks for, and their name; nil on a port or a
// path without one.
func (c *h2conn) fault(st *h2stream) (string, []rawFrame) {
	if c.p.twist != twistFault || c.rec.Page {
		return "", nil
	}
	name, ok := strings.CutPrefix(st.path, _faultPrefix)
	if !ok {
		return "", nil
	}
	return name, _faults[name]
}

// writeFault writes st's fault and gives the client _faultWait to react.
func (c *h2conn) writeFault(st *h2stream) {
	name, frames := c.fault(st)
	for _, f := range frames {
		id := uint32(0)
		if f.onStream {
			id = st.id
		}
		c.check(c.w.WriteRawFrame(f.typ, f.flags, id, f.payload))
	}
	c.note(transcript.H2Frame{Type: "FAULT", Stream: st.id, Fault: name})
	c.flush()
	c.faultStep, c.faultNext = c.endFault, time.After(_faultWait)
}

// endFault ends the response of a client that let the fault pass.
func (c *h2conn) endFault(st *h2stream) {
	if st.ignored {
		return
	}
	c.check(c.w.WriteData(st.id, true, nil))
	c.note(transcript.H2Frame{Type: "DATA", Flags: uint8(http2.FlagDataEndStream), Stream: st.id})
	c.flush()
}
