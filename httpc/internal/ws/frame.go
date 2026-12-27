package ws

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"github.com/0xConstant1/wiredin"
)

// opcode is a frame's kind (RFC 6455 5.2).
type opcode byte

const (
	opContinuation opcode = 0x0
	opText         opcode = 0x1
	opBinary       opcode = 0x2
	opClose        opcode = 0x8
	opPing         opcode = 0x9
	opPong         opcode = 0xa
)

func (op opcode) control() bool { return op >= opClose }

const (
	_fin        = 0x80
	_deflated   = 0x40 // RSV1, permessage-deflate's
	_masked     = 0x80
	_maxControl = 125
	// _maxHeader is a frame header with a 64-bit length and a mask.
	_maxHeader = 14
)

// header is a server frame's header.
type header struct {
	op     opcode
	fin    bool
	rsv    byte // the three reserved bits, where they are in the first octet
	masked bool
	mask   [4]byte
	length uint64
	long   bool // the length took more octets than it needs
}

func readHeader(br *bufio.Reader) (header, error) {
	var b [8]byte
	if _, err := io.ReadFull(br, b[:2]); err != nil {
		return header{}, err
	}
	h := header{
		op:     opcode(b[0] & 0x0f),
		fin:    b[0]&_fin != 0,
		rsv:    b[0] & 0x70,
		masked: b[1]&_masked != 0,
		length: uint64(b[1] &^ _masked),
	}
	switch h.length {
	case 126:
		if _, err := io.ReadFull(br, b[:2]); err != nil {
			return header{}, noEOF(err)
		}
		h.length = uint64(binary.BigEndian.Uint16(b[:2]))
		h.long = h.length < 126
	case 127:
		if _, err := io.ReadFull(br, b[:8]); err != nil {
			return header{}, noEOF(err)
		}
		h.length = binary.BigEndian.Uint64(b[:8])
		h.long = h.length < 1<<16
	}
	if h.masked {
		if _, err := io.ReadFull(br, h.mask[:]); err != nil {
			return header{}, noEOF(err)
		}
	}
	return h, nil
}

func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// fault returns the first rule of RFC 6455 that h breaks, or 0. deflate says that
// permessage-deflate is on, and within that a message is open.
func (h header) fault(deflate, within bool) wiredin.WebSocketFault {
	allowed := byte(0)
	if deflate && (h.op == opText || h.op == opBinary) {
		allowed = _deflated
	}
	switch {
	case h.masked:
		return wiredin.FaultMasked
	case h.rsv&^allowed != 0:
		return wiredin.FaultReserved
	case h.op > opBinary && h.op < opClose, h.op > opPong:
		return wiredin.FaultOpcode
	case h.op.control() && (!h.fin || h.length > _maxControl):
		return wiredin.FaultControl
	case h.length>>63 != 0, h.long:
		return wiredin.FaultLength
	case h.op == opContinuation && !within:
		return wiredin.FaultContinuation
	case (h.op == opText || h.op == opBinary) && within:
		return wiredin.FaultUnfinished
	}
	return 0
}

// appendFrame appends a client's frame, masked with a new key, to b.
func appendFrame(b []byte, first byte, payload []byte) []byte {
	b = append(b, first)
	switch n := len(payload); {
	case n < 126:
		b = append(b, _masked|byte(n))
	case n < 1<<16:
		b = binary.BigEndian.AppendUint16(append(b, _masked|126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, _masked|127), uint64(n))
	}
	var key [4]byte
	_, _ = rand.Read(key[:]) // never fails
	b = append(b, key[:]...)
	start := len(b)
	b = append(slices.Grow(b, len(payload)), payload...)
	maskBytes(b[start:], key)
	return b
}

func maskBytes(p []byte, key [4]byte) {
	k := uint64(binary.LittleEndian.Uint32(key[:]))
	k |= k << 32
	i := 0
	for ; i+8 <= len(p); i += 8 {
		binary.LittleEndian.PutUint64(p[i:], binary.LittleEndian.Uint64(p[i:])^k)
	}
	for ; i < len(p); i++ {
		p[i] ^= key[i&3]
	}
}
