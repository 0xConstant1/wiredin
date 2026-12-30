// Package ws speaks the WebSocket protocol (RFC 6455) over an open tunnel as a profile's client
// does.
package ws

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// MessageType is what a message holds.
type MessageType int

const (
	Text   MessageType = MessageType(opText) // UTF-8 text
	Binary MessageType = MessageType(opBinary)
)

// CloseCode is why a WebSocket closes (RFC 6455 7.4).
type CloseCode int

const (
	CloseNormal          CloseCode = 1000
	CloseGoingAway       CloseCode = 1001
	CloseProtocolError   CloseCode = 1002
	CloseUnsupportedData CloseCode = 1003
	// CloseNoStatus is a Close without a code; it is never on the wire.
	CloseNoStatus        CloseCode = 1005
	CloseInvalidPayload  CloseCode = 1007
	ClosePolicyViolation CloseCode = 1008
	CloseTooBig          CloseCode = 1009
	CloseInternalError   CloseCode = 1011
)

// onWire reports whether a Close may carry c.
func (c CloseCode) onWire() bool {
	switch {
	case c >= 3000 && c < 5000:
		return true
	case c < 1000 || c > 1014:
		return false
	}
	return c != 1004 && c != 1005 && c != 1006
}

var (
	// ErrClosed is what a WebSocket the caller closed returns.
	ErrClosed = errors.New("websocket closed")
	// ErrTooBig is a message above the read limit.
	ErrTooBig = errors.New("message is larger than the read limit")

	errNoAnswer = errors.New("the server did not answer the Close")
)

// CloseError is the server's Close.
type CloseError struct {
	Code   CloseCode // CloseNoStatus when it had none
	Reason string
}

func (e *CloseError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("the server closed the websocket with code %d", e.Code)
	}
	return fmt.Sprintf("the server closed the websocket with code %d: %q", e.Code, e.Reason)
}

// FaultError is the server breaking a rule of the protocol.
type FaultError struct {
	Fault  wiredin.WebSocketFault
	Reason string
}

func (e *FaultError) Error() string { return "the server broke the websocket protocol: " + e.Reason }

// _faults is what each fault is called, and the words Chrome 159 closes with.
var _faults = map[wiredin.WebSocketFault]struct{ reason, chrome string }{
	wiredin.FaultMasked:       {"masked frame", "Masked frame from server"},
	wiredin.FaultReserved:     {"reserved bit set", "Invalid reserved bit"},
	wiredin.FaultOpcode:       {"reserved opcode", "Unknown opcode"},
	wiredin.FaultControl:      {"fragmented or long control frame", "WebSocket Protocol Error"},
	wiredin.FaultLength:       {"length not in its shortest form", "WebSocket Protocol Error"},
	wiredin.FaultContinuation: {"continuation of no message", "Unexpected continuation"},
	wiredin.FaultUnfinished:   {"message inside another", "Previous data frame unfinished"},
	wiredin.FaultUTF8:         {"text is not UTF-8", "Invalid UTF-8 in text frame"},
	wiredin.FaultCloseCode:    {"bad close code", ""},
	wiredin.FaultDeflate:      {"message does not decompress", "WebSocket Protocol Error"},
}

func faulty(f wiredin.WebSocketFault) error {
	return &FaultError{Fault: f, Reason: _faults[f].reason}
}

type message struct {
	typ MessageType
	p   []byte
}

// Conn is an open WebSocket. A goroutine of its own reads it, answers Pings and Closes, and
// hands each message to Read. It ends once the connection does.
type Conn struct {
	s       wiredin.WebSocketStack
	rw      wire.Conn
	br      *bufio.Reader
	deflate *Deflate // nil: off
	limit   atomic.Int64

	msgs     chan message  // unbuffered: the reader → Read
	readDone chan struct{} // closed once no message follows; err says why
	err      error         // written before readDone closes
	done     chan struct{} // closed once the connection and the reader ended
	quit     chan struct{} // closed by CloseNow
	quitOnce sync.Once
	// closing is closed once the caller closes, after which messages are dropped.
	closing     chan struct{}
	closingOnce sync.Once
	pongs       *time.Timer // PongEvery's, or nil

	// sem is held by the one who writes; the fields up to controls are its.
	sem        chan struct{}
	buf        []byte
	unanswered bool // the server's Close gets no answer (WebSocketStack.BadCodeUnanswered)
	comp       *compressor
	ring       int // how much of FragmentRing's ring is taken
	closeSent  chan struct{}
	sentClose  bool
	controlsMu sync.Mutex
	controls   [][]byte // control frames of the reader's that wait for the writer
}

// New starts speaking over rw, whose opening handshake is done. d is permessage-deflate as the
// server accepted it, or nil.
func New(rw wire.Conn, s wiredin.WebSocketStack, d *Deflate) (*Conn, error) {
	c := &Conn{
		s:         s,
		rw:        rw,
		br:        bufio.NewReader(rw),
		deflate:   d,
		msgs:      make(chan message),
		readDone:  make(chan struct{}),
		done:      make(chan struct{}),
		quit:      make(chan struct{}),
		closing:   make(chan struct{}),
		sem:       make(chan struct{}, 1),
		closeSent: make(chan struct{}),
	}
	if d != nil {
		var err error
		if c.comp, err = newCompressor(d); err != nil {
			return nil, err
		}
	}
	if s.PongEvery > 0 {
		c.sem <- struct{}{} // the timer's function waits for c.pongs
		c.pongs = time.AfterFunc(s.PongEvery, c.pong)
		c.release()
	}
	go c.run()
	return c, nil
}

// SetReadLimit fails the WebSocket at a message above n octets, decompressed; 0 has no limit.
func (c *Conn) SetReadLimit(n int64) { c.limit.Store(max(n, 0)) }

// Read returns the next message. Once the server closed, it returns its *CloseError. Ending ctx
// ends the Read alone.
func (c *Conn) Read(ctx context.Context) (MessageType, []byte, error) {
	select {
	case m := <-c.msgs:
		return m.typ, m.p, nil
	case <-c.readDone:
		return 0, nil, c.err
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

// Write sends a message. Ending ctx once part of it went out ends the connection.
func (c *Conn) Write(ctx context.Context, t MessageType, p []byte) error {
	switch {
	case t != Text && t != Binary:
		return fmt.Errorf("unknown message type %d", t)
	case t == Text && !utf8.Valid(p):
		return errors.New("text message is not UTF-8")
	}
	return c.write(ctx, func() error { return c.writeMessage(opcode(t), p) })
}

// Ping sends a Ping, whose answer is dropped.
func (c *Conn) Ping(ctx context.Context, p []byte) error {
	if len(p) > _maxControl {
		return fmt.Errorf("ping payload of %d octets is above %d", len(p), _maxControl)
	}
	return c.write(ctx, func() error { return c.writeFrame(_fin|byte(opPing), p, false) })
}

// Close sends a Close and waits for the server's, and then for the connection to end, for as long
// as the stack says or until ctx ends. A code of 0 or CloseNoStatus sends none. It returns nil
// when both sides sent a Close. The connection is closed either way.
func (c *Conn) Close(ctx context.Context, code CloseCode, reason string) error {
	payload, err := closePayload(code, reason)
	if err != nil {
		return err
	}
	c.closingOnce.Do(func() { close(c.closing) })
	defer c.CloseNow()
	if err := c.write(ctx, func() error { return c.sendClose(payload) }); err != nil {
		select {
		case <-c.readDone: // the server closed first
		default:
			return err
		}
	}
	var late <-chan time.Time
	if c.s.CloseTimeout > 0 {
		t := time.NewTimer(c.s.CloseTimeout)
		defer t.Stop()
		late = t.C
	}
	select {
	case <-c.readDone:
	case <-late:
		return errNoAnswer
	case <-ctx.Done():
		return ctx.Err()
	}
	if _, ok := errors.AsType[*CloseError](c.err); !ok {
		return c.err
	}
	select {
	case <-c.done:
	case <-ctx.Done():
	}
	return nil
}

// CloseNow ends the connection without a Close, and waits for the reader.
func (c *Conn) CloseNow() {
	c.quitOnce.Do(func() { close(c.quit) })
	c.closingOnce.Do(func() { close(c.closing) })
	c.rw.Close()
	<-c.done
}

func closePayload(code CloseCode, reason string) ([]byte, error) {
	if code == 0 || code == CloseNoStatus {
		if reason != "" {
			return nil, errors.New("a close reason needs a code")
		}
		return nil, nil
	}
	switch {
	case !code.onWire():
		return nil, fmt.Errorf("close code %d cannot be sent", code)
	case len(reason) > _maxControl-2:
		return nil, fmt.Errorf("close reason of %d octets is above %d", len(reason), _maxControl-2)
	case !utf8.ValidString(reason):
		return nil, errors.New("close reason is not UTF-8")
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...), nil
}

// write has f write once no one else does, and ends the connection when f fails or ctx ends
// during it.
func (c *Conn) write(ctx context.Context, f func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.ended()
	}
	defer c.release()
	if c.sentClose {
		return c.ended()
	}
	stop := context.AfterFunc(ctx, func() { c.rw.Close() })
	err := f()
	if !stop() && err != nil {
		return ctx.Err()
	}
	if err != nil {
		c.rw.Close()
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// ended is why no more goes out.
func (c *Conn) ended() error {
	select {
	case <-c.readDone:
		return c.err
	default:
		return ErrClosed
	}
}

// release lets others write, after the control frames that came up meanwhile.
func (c *Conn) release() {
	<-c.sem
	c.sendControls()
}

// control sends a control frame of the reader's, or leaves it to the one who is writing, so that
// a long write never keeps the reader from reading.
func (c *Conn) control(op opcode, payload []byte) {
	c.controlsMu.Lock()
	c.controls = append(c.controls, append([]byte{_fin | byte(op)}, payload...))
	c.controlsMu.Unlock()
	c.sendControls()
}

func (c *Conn) sendControls() {
	for c.waiting() {
		select {
		case c.sem <- struct{}{}:
		default:
			return // whoever writes sends them
		}
		c.controlsMu.Lock()
		frames := c.controls
		c.controls = nil
		c.controlsMu.Unlock()
		for _, f := range frames {
			var err error
			switch {
			case c.sentClose:
			case opcode(f[0]&0x0f) == opClose:
				c.closes()
				err = c.writeAnswer(f[0], f[1:], true)
			default:
				err = c.writeAnswer(f[0], f[1:], false)
			}
			if err != nil {
				c.rw.Close()
			}
		}
		<-c.sem
	}
}

func (c *Conn) waiting() bool {
	c.controlsMu.Lock()
	defer c.controlsMu.Unlock()
	return len(c.controls) > 0
}

// pong is PongEvery's.
func (c *Conn) pong() {
	select {
	case <-c.readDone:
		return
	default:
	}
	c.control(opPong, nil)
	c.sem <- struct{}{}
	c.pongs.Reset(c.s.PongEvery)
	c.release()
}

// sendClose sends our Close, the last frame we send.
func (c *Conn) sendClose(payload []byte) error {
	c.closes()
	return c.writeFrame(_fin|byte(opClose), payload, true)
}

// closes notes that our Close is about to go out.
func (c *Conn) closes() {
	c.sentClose = true
	close(c.closeSent)
}

// writeAnswer writes a control frame that answers the server, or tells it of its fault, which
// has a payload of at most 125 octets. AnswerInPieces cuts it after the header and the mask, and
// over HTTP/1.1 a Close after its code too.
func (c *Conn) writeAnswer(first byte, payload []byte, last bool) error {
	if !c.s.AnswerInPieces {
		return c.writeFrame(first, payload, last)
	}
	cuts := []int{2, 4}
	if _, h2 := c.rw.(Faulter); !h2 && opcode(first&0x0f) == opClose && len(payload) > 2 {
		cuts = append(cuts, 2)
	}
	return c.rw.WritePieces(appendFrame(nil, first, payload), cuts, last)
}

// writeMessage cuts a message into frames as the stack says and compresses it where it does.
func (c *Conn) writeMessage(op opcode, p []byte) error {
	pieces := [][]byte{p}
	if c.s.FragmentRing > 0 {
		pieces = c.cutRing(p)
	}
	if c.comp == nil || len(p) < c.s.DeflateMin {
		for i, piece := range pieces {
			if err := c.writeFrame(first(op, i == 0, i == len(pieces)-1), piece, false); err != nil {
				return err
			}
		}
		return nil
	}
	began := false
	for i, piece := range pieces {
		last := i == len(pieces)-1
		out, err := c.comp.add(piece, last)
		if err != nil {
			return err
		}
		switch {
		case len(out) == 0 && !last:
			continue // the compressor kept it all
		case len(out) >= len(p) &&
			(c.s.DeflateShrinks || c.s.DeflateSmaller && c.deflate.ClientNoTakeover):
			c.comp.forget()
			return c.writeFrame(first(op, true, true), p, false)
		}
		b := first(op, !began, last)
		if !began {
			b |= _deflated
		}
		began = true
		if err := c.writeFrame(b, out, false); err != nil {
			return err
		}
	}
	return nil
}

// first is the first octet of a message's frame.
func first(op opcode, begins, ends bool) byte {
	b := byte(opContinuation)
	if begins {
		b = byte(op)
	}
	if ends {
		b |= _fin
	}
	return b
}

// cutRing cuts p where a ring buffer that held every message before it wraps around.
func (c *Conn) cutRing(p []byte) [][]byte {
	if len(p) <= c.s.FragmentAbove {
		c.ring = (c.ring + len(p)) % c.s.FragmentRing
		return [][]byte{p}
	}
	var pieces [][]byte
	for {
		n := min(len(p), c.s.FragmentRing-c.ring)
		pieces = append(pieces, p[:n])
		c.ring = (c.ring + n) % c.s.FragmentRing
		if p = p[n:]; len(p) == 0 {
			return pieces
		}
	}
}

// writeFrame writes one frame in the writes the stack gives it. last says that none follows.
func (c *Conn) writeFrame(first byte, payload []byte, last bool) error {
	b := appendFrame(c.buf[:0], first, payload)
	if cap(b) <= 64<<10 {
		c.buf = b
	}
	if n := c.s.HeaderApart; n > 0 && len(payload) > n {
		h := len(b) - len(payload)
		if _, err := c.rw.Write(b[:h]); err != nil {
			return err
		}
		b = b[h:]
	}
	for n := c.s.WriteMax; n > 0 && len(b) > n; b = b[n:] {
		if _, err := c.rw.Write(b[:n]); err != nil {
			return err
		}
	}
	if last {
		_, err := c.rw.WriteLast(b)
		return err
	}
	_, err := c.rw.Write(b)
	return err
}

// Faulter is a wire.Conn, one over HTTP/2, that ends itself when the server breaks the protocol,
// in place of WebSocketStack.OnFault's Close.
type Faulter interface{ Fault() }

// run reads the connection until it ends.
func (c *Conn) run() {
	defer close(c.done)
	defer c.rw.Close()
	err := c.read()
	ce, closed := errors.AsType[*CloseError](err)
	fe, broken := errors.AsType[*FaultError](err)
	switch {
	case closed && c.unanswered:
		c.rw.Close()
	case closed && !c.s.AppCloses:
		var payload []byte
		if ce.Code != CloseNoStatus {
			payload = append(binary.BigEndian.AppendUint16(nil, uint16(ce.Code)), ce.Reason...)
		}
		c.control(opClose, payload)
	case broken:
		if f, ok := c.rw.(Faulter); ok {
			f.Fault()
		} else {
			c.report(fe.Fault)
		}
	case errors.Is(err, ErrTooBig):
		payload, _ := closePayload(CloseTooBig, "")
		c.control(opClose, payload)
	}
	if !closed {
		select {
		case <-c.quit:
			err = ErrClosed
		default:
		}
	}
	c.err = err
	close(c.readDone)
	if c.pongs != nil {
		c.sem <- struct{}{}
		c.pongs.Stop()
		c.release()
	}
	if !closed || c.unanswered {
		return
	}
	select {
	case <-c.closeSent:
	case <-c.quit:
		return
	}
	// Our Close may still be on its way out. The writer has sem until it is.
	select {
	case c.sem <- struct{}{}:
		c.release()
	case <-c.quit:
		return
	}
	if c.s.HangupTimeout > 0 {
		t := time.AfterFunc(c.s.HangupTimeout, func() { c.rw.Close() })
		defer t.Stop()
		_, _ = io.Copy(io.Discard, c.br)
	}
}

// report tells the server of its fault, as the stack says.
func (c *Conn) report(f wiredin.WebSocketFault) {
	if slices.Contains(c.s.SilentFaults, f) {
		return
	}
	code, reason := CloseProtocolError, ""
	switch c.s.OnFault {
	case wiredin.FaultSilent:
		return
	case wiredin.FaultProtocol:
	case wiredin.FaultCode:
		if f == wiredin.FaultUTF8 {
			code = CloseInvalidPayload
		}
	case wiredin.FaultReason:
		reason = _faults[f].chrome
	}
	payload, _ := closePayload(code, reason)
	c.control(opClose, payload)
}

// read handles frames until the server's Close, a fault or the end of the connection.
func (c *Conn) read() error {
	var (
		within   bool // a message is open
		typ      MessageType
		deflated bool
		msg      bytes.Buffer
		text     utf8Checker // UTF8AtOnce's
		inflate  = decompressor{d: c.deflate}
	)
	for {
		h, err := readHeader(c.br)
		if err != nil {
			return fmt.Errorf("read: %w", noEOF(err))
		}
		// A fault that is ignored must not hide the next one.
		for f := h.fault(c.deflate != nil, within); f != 0; f = h.fault(c.deflate != nil, within) {
			if h.length>>63 != 0 || !slices.Contains(c.s.Ignores, f) {
				return faulty(f)
			}
			switch f {
			case wiredin.FaultMasked:
				h.masked = false
			case wiredin.FaultLength:
				h.long = false
			}
		}
		if h.op.control() {
			payload := make([]byte, h.length)
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return fmt.Errorf("read: %w", noEOF(err))
			}
			maskBytes(payload, h.mask)
			switch h.op {
			case opPing:
				c.control(opPong, payload)
			case opClose:
				return c.serverClose(payload)
			}
			continue
		}
		if h.op != opContinuation {
			within, typ, deflated = true, MessageType(h.op), h.rsv&_deflated != 0
			msg = bytes.Buffer{} // the last message has its octets
			text = utf8Checker{}
		}
		limit := c.limit.Load()
		if limit > 0 && h.length > uint64(limit)-min(uint64(limit), uint64(msg.Len())) {
			return ErrTooBig
		}
		start := msg.Len()
		dst := io.Writer(&msg)
		if c.s.UTF8AtOnce && typ == Text && !deflated && !h.masked {
			dst = io.MultiWriter(&msg, &text)
		}
		if _, err := io.CopyN(dst, c.br, int64(h.length)); errors.Is(err, errNotUTF8) {
			return faulty(wiredin.FaultUTF8)
		} else if err != nil {
			return fmt.Errorf("read: %w", noEOF(err))
		}
		maskBytes(msg.Bytes()[start:], h.mask)
		if !h.fin {
			continue
		}
		within = false
		p := msg.Bytes()
		if deflated {
			p, err = inflate.message(p, limit)
			switch {
			case errors.Is(err, ErrTooBig):
				return err
			case err != nil:
				return faulty(wiredin.FaultDeflate)
			}
		}
		if typ == Text && !utf8.Valid(p) && !slices.Contains(c.s.Ignores, wiredin.FaultUTF8) {
			return faulty(wiredin.FaultUTF8)
		}
		select {
		case c.msgs <- message{typ: typ, p: p}:
		case <-c.closing:
		}
	}
}

var errNotUTF8 = errors.New("not UTF-8")

// utf8Checker fails the Write that makes the octets so far impossible to go on as UTF-8.
type utf8Checker struct{ cut []byte } // the start of a rune

func (u *utf8Checker) Write(p []byte) (int, error) {
	n := len(p)
	if len(u.cut) > 0 {
		p = append(u.cut, p...)
	}
	// A rune cut short is among the last three octets.
	end := len(p)
	for i := 1; i < utf8.UTFMax && i <= len(p); i++ {
		if b := p[len(p)-i:]; utf8.RuneStart(b[0]) {
			if !utf8.FullRune(b) {
				end = len(p) - i
			}
			break
		}
	}
	if !utf8.Valid(p[:end]) {
		return 0, errNotUTF8
	}
	u.cut = append([]byte(nil), p[end:]...)
	return n, nil
}

// serverClose reads the payload of the server's Close.
func (c *Conn) serverClose(p []byte) error {
	if len(p) == 0 {
		return &CloseError{Code: CloseNoStatus}
	}
	if len(p) > 1 {
		code := CloseCode(binary.BigEndian.Uint16(p))
		var bad bool
		switch {
		case c.s.CloseCodes != nil:
			bad = !slices.Contains(c.s.CloseCodes, int(code)) && (code < 3000 || code > 4999)
		case c.s.BadCloseCodes != nil:
			bad = slices.Contains(c.s.BadCloseCodes, int(code))
		default:
			bad = !code.onWire()
		}
		if bad && c.s.BadCodeUnanswered {
			c.unanswered = true
			return &CloseError{Code: CloseNoStatus}
		}
		if !bad && utf8.Valid(p[2:]) {
			return &CloseError{Code: code, Reason: strings.Clone(string(p[2:]))}
		}
	}
	if slices.Contains(c.s.Ignores, wiredin.FaultCloseCode) {
		return &CloseError{Code: CloseNoStatus}
	}
	return faulty(wiredin.FaultCloseCode)
}
