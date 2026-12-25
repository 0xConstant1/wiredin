package h2

import (
	"encoding/binary"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// The append functions write the frames a client sends (RFC 9113 6). They write the
// HEADERS PRIORITY fields whenever a priority is given, which x/net's Framer skips for an
// all-zero one, and they cannot fail.

const (
	_clientPreface  = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	_frameHeaderLen = 9
	_priorityLen    = 5 // a stream dependency and a weight
)

// frameType is a frame's type as on the wire (RFC 9113 6).
type frameType uint8

const (
	frameData         frameType = 0x0
	frameHeaders      frameType = 0x1
	framePriority     frameType = 0x2
	frameRSTStream    frameType = 0x3
	frameSettings     frameType = 0x4
	framePing         frameType = 0x6
	frameGoAway       frameType = 0x7
	frameWindowUpdate frameType = 0x8
	frameContinuation frameType = 0x9
)

// frameFlags are a frame's flags; each bit means something for some types only.
type frameFlags uint8

const (
	flagEndStream  frameFlags = 0x1 // DATA, HEADERS
	flagAck        frameFlags = 0x1 // SETTINGS, PING
	flagEndHeaders frameFlags = 0x4 // HEADERS, CONTINUATION
	flagPadded     frameFlags = 0x8 // DATA, HEADERS
	flagPriority   frameFlags = 0x20
)

func appendFrameHeader(
	b []byte, length int, t frameType, flags frameFlags, id uint32,
) []byte {
	b = append(b, byte(length>>16), byte(length>>8), byte(length), byte(t), byte(flags))
	return binary.BigEndian.AppendUint32(b, id)
}

func appendSettings(b []byte, settings []wiredin.H2Setting) []byte {
	b = appendFrameHeader(b, 6*len(settings), frameSettings, 0, 0)
	for _, s := range settings {
		b = binary.BigEndian.AppendUint16(b, uint16(s.ID))
		b = binary.BigEndian.AppendUint32(b, s.Value)
	}
	return b
}

func appendSettingsAck(b []byte) []byte {
	return appendFrameHeader(b, 0, frameSettings, flagAck, 0)
}

func appendWindowUpdate(b []byte, id uint32, increment uint32) []byte {
	b = appendFrameHeader(b, 4, frameWindowUpdate, 0, id)
	return binary.BigEndian.AppendUint32(b, increment)
}

func appendPriority(b []byte, id uint32, p wiredin.H2Priority) []byte {
	b = appendFrameHeader(b, _priorityLen, framePriority, 0, id)
	return appendPriorityFields(b, p)
}

func appendPriorityFields(b []byte, p wiredin.H2Priority) []byte {
	dep := p.StreamDep
	if p.Exclusive {
		dep |= 1 << 31
	}
	b = binary.BigEndian.AppendUint32(b, dep)
	return append(b, p.Weight)
}

func appendHeaders(
	b []byte, id uint32, flags frameFlags, p *wiredin.H2Priority, fragment []byte,
) []byte {
	length := len(fragment)
	if p != nil {
		flags |= flagPriority
		length += _priorityLen
	}
	b = appendFrameHeader(b, length, frameHeaders, flags, id)
	if p != nil {
		b = appendPriorityFields(b, *p)
	}
	return append(b, fragment...)
}

func appendContinuation(b []byte, id uint32, end bool, fragment []byte) []byte {
	var flags frameFlags
	if end {
		flags = flagEndHeaders
	}
	b = appendFrameHeader(b, len(fragment), frameContinuation, flags, id)
	return append(b, fragment...)
}

func appendData(b []byte, id uint32, end bool, p []byte) []byte {
	var flags frameFlags
	if end {
		flags = flagEndStream
	}
	b = appendFrameHeader(b, len(p), frameData, flags, id)
	return append(b, p...)
}

func appendPing(b []byte, ack bool, data [8]byte) []byte {
	var flags frameFlags
	if ack {
		flags = flagAck
	}
	b = appendFrameHeader(b, len(data), framePing, flags, 0)
	return append(b, data[:]...)
}

func appendRSTStream(b []byte, id uint32, code wire.ErrCode) []byte {
	b = appendFrameHeader(b, 4, frameRSTStream, 0, id)
	return binary.BigEndian.AppendUint32(b, uint32(code))
}

// appendGoAway writes a GOAWAY. A client's last stream id is the highest server-initiated
// stream it processed, which is always 0, since it accepts no push.
func appendGoAway(b []byte, code wire.ErrCode, debug string) []byte {
	b = appendFrameHeader(b, 8+len(debug), frameGoAway, 0, 0)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(code))
	return append(b, debug...)
}
