package h2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

var _t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const _idle = time.Minute

// frame is one frame the client wrote, cut per RFC 9113 4.1.
type frame struct {
	typ     frameType
	flags   frameFlags
	id      uint32
	payload []byte
}

// readFrames cuts b into frames. It reads the wire format independently of the machine's
// writers: the byte-exact flights in TestReferenceFlights tie both to x/net's Framer.
func readFrames(b []byte) ([]frame, error) {
	var frames []frame
	for len(b) > 0 {
		if len(b) < _frameHeaderLen {
			return nil, fmt.Errorf("%d bytes left, short of a frame header", len(b))
		}
		n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if b[5]&0x80 != 0 {
			return nil, errors.New("reserved stream id bit set")
		}
		if len(b) < _frameHeaderLen+n {
			return nil, fmt.Errorf("frame of %d bytes with %d left", n, len(b)-_frameHeaderLen)
		}
		frames = append(frames, frame{
			typ:     frameType(b[3]),
			flags:   frameFlags(b[4]),
			id:      binary.BigEndian.Uint32(b[5:9]),
			payload: b[_frameHeaderLen : _frameHeaderLen+n],
		})
		b = b[_frameHeaderLen+n:]
	}
	return frames, nil
}

var _settingNames = map[wiredin.H2SettingID]string{
	wiredin.SettingHeaderTableSize:       "HEADER_TABLE_SIZE",
	wiredin.SettingEnablePush:            "ENABLE_PUSH",
	wiredin.SettingMaxConcurrentStreams:  "MAX_CONCURRENT_STREAMS",
	wiredin.SettingInitialWindowSize:     "INITIAL_WINDOW_SIZE",
	wiredin.SettingMaxFrameSize:          "MAX_FRAME_SIZE",
	wiredin.SettingMaxHeaderListSize:     "MAX_HEADER_LIST_SIZE",
	wiredin.SettingEnableConnectProtocol: "ENABLE_CONNECT_PROTOCOL",
	wiredin.SettingNoRFC7540Priorities:   "NO_RFC7540_PRIORITIES",
}

// harness drives a machine on a fake clock and records what it does as text: each socket
// write as its frames, each header block as its fields, and each result and delivery.
type harness struct {
	t   *testing.T
	m   *machine
	now time.Time

	raw    [][]byte
	writes []string
	blocks []string
	events []string

	dec        *hpack.Decoder
	block      []byte // a header block whose CONTINUATIONs are still to come
	blockID    uint32
	maxFrame   int // the server's SETTINGS_MAX_FRAME_SIZE, which every frame must respect
	sawPreface bool
	sawEnd     bool
}

type step func(h *harness)

func newHarness(t *testing.T, s wiredin.H2Stack) *harness {
	t.Helper()
	if err := (wiredin.HTTPStack{H2: &s}).Validate(); err != nil {
		t.Fatal(err)
	}
	dec := hpack.NewDecoder(4096, nil)
	dec.SetAllowedMaxDynamicTableSize(1 << 20)
	h := &harness{t: t, now: _t0, dec: dec, maxFrame: _defaultMaxFrame}
	h.m = newMachine(s, _idle, h.now)
	h.drain()
	return h
}

func (h *harness) run(steps ...step) {
	for _, s := range steps {
		s(h)
		h.drain()
	}
}

func (h *harness) drain() {
	for _, w := range h.m.flush() {
		h.raw = append(h.raw, w)
		h.writes = append(h.writes, h.describe(w))
	}
	for _, d := range h.m.deliveries() {
		h.events = append(h.events, describeDelivery(d))
	}
	if err := h.m.ended(); err != nil && !h.sawEnd {
		h.sawEnd = true
		h.events = append(h.events, "ended "+describeErr(err))
	}
}

func (h *harness) describe(w []byte) string {
	var parts []string
	if !h.sawPreface {
		rest, ok := bytes.CutPrefix(w, []byte(_clientPreface))
		if !ok {
			h.t.Fatalf("first write %x does not start with the client preface", w)
		}
		parts = append(parts, "PREFACE")
		w = rest
		h.sawPreface = true
	}
	frames, err := readFrames(w)
	if err != nil {
		h.t.Fatalf("write %x: %v", w, err)
	}
	for _, f := range frames {
		parts = append(parts, h.describeFrame(f))
	}
	return strings.Join(parts, "; ")
}

func (h *harness) describeFrame(f frame) string {
	t := h.t
	if h.blockID != 0 && (f.typ != frameContinuation || f.id != h.blockID) {
		t.Errorf("frame type %d on stream %d inside stream %d's header block",
			f.typ, f.id, h.blockID)
	}
	switch f.typ {
	case frameData, frameHeaders, frameContinuation:
		if len(f.payload) > h.maxFrame {
			t.Errorf("frame type %d of %d bytes, above the max frame size %d",
				f.typ, len(f.payload), h.maxFrame)
		}
		if f.id == 0 || f.id%2 == 0 {
			t.Errorf("frame type %d on stream %d", f.typ, f.id)
		}
	}
	switch f.typ {
	case frameSettings:
		return h.describeSettings(f)
	case frameWindowUpdate:
		h.expectLen(f, 4)
		return fmt.Sprintf("WINDOW_UPDATE %d +%d", f.id, binary.BigEndian.Uint32(f.payload))
	case framePriority:
		h.expectLen(f, _priorityLen)
		return fmt.Sprintf("PRIORITY %d %s", f.id, describePriority(f.payload))
	case frameHeaders:
		return h.describeHeaders(f)
	case frameContinuation:
		h.block = append(h.block, f.payload...)
		if f.flags&flagEndHeaders == 0 {
			return fmt.Sprintf("CONTINUATION %d", f.id)
		}
		h.decodeBlock()
		return fmt.Sprintf("CONTINUATION %d END_HEADERS", f.id)
	case frameData:
		end := ""
		if f.flags&flagEndStream != 0 {
			end = " END_STREAM"
		}
		return fmt.Sprintf("DATA %d %d%s", f.id, len(f.payload), end)
	case framePing:
		h.expectLen(f, 8)
		if f.flags&flagAck != 0 {
			return fmt.Sprintf("PING ACK %x", f.payload)
		}
		return fmt.Sprintf("PING %x", f.payload)
	case frameRSTStream:
		h.expectLen(f, 4)
		code := wire.ErrCode(binary.BigEndian.Uint32(f.payload))
		return fmt.Sprintf("RST_STREAM %d %v", f.id, code)
	case frameGoAway:
		if len(f.payload) < 8 {
			h.t.Fatalf("GOAWAY has %d bytes, want at least 8", len(f.payload))
		}
		s := fmt.Sprintf("GOAWAY %d %v", binary.BigEndian.Uint32(f.payload),
			wire.ErrCode(binary.BigEndian.Uint32(f.payload[4:])))
		if debug := f.payload[8:]; len(debug) > 0 {
			s += fmt.Sprintf(" debug=%q", debug)
		}
		return s
	}
	t.Errorf("unexpected frame type %d", f.typ)
	return "?"
}

func (h *harness) expectLen(f frame, n int) {
	if len(f.payload) != n {
		h.t.Fatalf("frame type %d has %d bytes, want %d", f.typ, len(f.payload), n)
	}
}

func (h *harness) describeSettings(f frame) string {
	if f.id != 0 {
		h.t.Errorf("SETTINGS on stream %d", f.id)
	}
	if f.flags&flagAck != 0 {
		h.expectLen(f, 0)
		return "SETTINGS ACK"
	}
	if len(f.payload)%6 != 0 {
		h.t.Fatalf("SETTINGS of %d bytes", len(f.payload))
	}
	s := "SETTINGS"
	for p := f.payload; len(p) > 0; p = p[6:] {
		id := wiredin.H2SettingID(binary.BigEndian.Uint16(p))
		name, ok := _settingNames[id]
		if !ok {
			name = fmt.Sprintf("%#x", uint16(id))
		}
		s += fmt.Sprintf(" %s=%d", name, binary.BigEndian.Uint32(p[2:]))
	}
	return s
}

func (h *harness) describeHeaders(f frame) string {
	if f.flags&flagPadded != 0 {
		h.t.Errorf("padded HEADERS on stream %d", f.id)
	}
	s := fmt.Sprintf("HEADERS %d", f.id)
	if f.flags&flagEndStream != 0 {
		s += " END_STREAM"
	}
	if f.flags&flagEndHeaders != 0 {
		s += " END_HEADERS"
	}
	fragment := f.payload
	if f.flags&flagPriority != 0 {
		h.expectAtLeast(f, _priorityLen)
		s += " PRIORITY " + describePriority(fragment[:_priorityLen])
		fragment = fragment[_priorityLen:]
	}
	h.blockID = f.id
	h.block = append(h.block[:0], fragment...)
	if f.flags&flagEndHeaders != 0 {
		h.decodeBlock()
	}
	return s
}

func (h *harness) expectAtLeast(f frame, n int) {
	if len(f.payload) < n {
		h.t.Fatalf("frame type %d has %d bytes, want at least %d", f.typ, len(f.payload), n)
	}
}

// decodeBlock records a finished header block: its stream, any dynamic table size update
// it starts with, and its fields.
func (h *harness) decodeBlock() {
	s := strconv.FormatUint(uint64(h.blockID), 10)
	for _, size := range sizeUpdates(h.block) {
		s += " size=" + strconv.FormatUint(size, 10)
	}
	fields, err := h.dec.DecodeFull(h.block)
	if err != nil {
		h.t.Fatalf("decode stream %d's block %x: %v", h.blockID, h.block, err)
	}
	for _, f := range fields {
		s += " " + f.Name + "=" + f.Value
	}
	h.blocks = append(h.blocks, s)
	h.blockID = 0
}

// sizeUpdates returns the dynamic table size updates a header block starts with
// (RFC 7541 6.3).
func sizeUpdates(b []byte) []uint64 {
	var sizes []uint64
	for len(b) > 0 && b[0]&0xe0 == 0x20 {
		v, n := hpackInt(b, 5)
		if n == 0 {
			break
		}
		sizes = append(sizes, v)
		b = b[n:]
	}
	return sizes
}

func hpackInt(b []byte, prefix uint) (uint64, int) {
	limit := uint64(1)<<prefix - 1
	v := uint64(b[0]) & limit
	if v < limit {
		return v, 1
	}
	var shift uint
	for i := 1; i < len(b); i++ {
		v += uint64(b[i]&0x7f) << shift
		shift += 7
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

func describePriority(p []byte) string {
	dep := binary.BigEndian.Uint32(p)
	s := fmt.Sprintf("dep=%d w=%d", dep&_maxStreamID, p[4])
	if dep>>31 != 0 {
		s += " excl"
	}
	return s
}

func describeDelivery(d delivery) string {
	switch d := d.(type) {
	case gotHead:
		s := fmt.Sprintf("head %d %d %s", d.id, d.status, describeFields(d.header))
		if d.end {
			s += " end"
		}
		return s
	case gotData:
		s := fmt.Sprintf("data %d %d", d.id, len(d.data))
		if d.end {
			s += " end"
		}
		return s
	case gotTrailer:
		return fmt.Sprintf("trailer %d %s", d.id, describeFields(d.trailer))
	case sendCredit:
		return fmt.Sprintf("credit %d", d.id)
	case streamClosed:
		return fmt.Sprintf("closed %d", d.id)
	case streamFailed:
		return fmt.Sprintf("failed %d %s", d.id, describeErr(d.err))
	}
	return fmt.Sprintf("%#v", d)
}

func describeFields(fields []wiredin.HeaderField) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		parts = append(parts, f.Name+"="+f.Value)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// describeErr names an error by the type or sentinel callers branch on.
func describeErr(err error) string {
	var (
		se *wire.StreamError
		ge *wire.GoAwayError
		ce *wire.ConnError
	)
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("stream-error %d %v remote=%t", se.StreamID, se.Code, se.Remote)
	case errors.As(err, &ge):
		return fmt.Sprintf("goaway last=%d %v", ge.LastStreamID, ge.Code)
	case errors.As(err, &ce):
		return fmt.Sprintf("conn-error %v", ce.Code)
	case errors.Is(err, errClosed):
		return "closed"
	case errors.Is(err, errIdle):
		return "idle"
	case errors.Is(err, errStreamClosed):
		return "stream-closed"
	case errors.Is(err, errNoStreamIDs):
		return "no-ids"
	}
	return err.Error()
}

// Steps.

func openReq(req *wire.Request) step {
	return func(h *harness) {
		id, err := h.m.open(h.now, req)
		if err != nil {
			h.events = append(h.events, "open: "+describeErr(err))
			return
		}
		h.events = append(h.events, fmt.Sprintf("open %d", id))
	}
}

func sendData(id uint32, n int, end bool) step {
	return func(h *harness) {
		sent, done, err := h.m.send(h.now, id, make([]byte, n), end)
		switch {
		case err != nil:
			h.events = append(h.events, fmt.Sprintf("send %d: %s", id, describeErr(err)))
		case done:
			h.events = append(h.events, fmt.Sprintf("sent %d %d end", id, sent))
		default:
			h.events = append(h.events, fmt.Sprintf("sent %d %d", id, sent))
		}
	}
}

func consume(id uint32, n int) step {
	return func(h *harness) { h.m.consumed(h.now, id, n) }
}

func resetStream(id uint32, code wire.ErrCode) step {
	return func(h *harness) { h.m.reset(h.now, id, code) }
}

// recv hands the machine a frame from the server.
func recv(in inbound) step {
	return func(h *harness) {
		if s, ok := in.(inSettings); ok {
			for _, st := range s.settings {
				if st.ID == wiredin.SettingMaxFrameSize && st.Value >= _defaultMaxFrame {
					h.maxFrame = int(st.Value)
				}
			}
		}
		h.m.onFrame(h.now, in)
	}
}

// mark records label among the writes, to pin what went out before it.
func mark(label string) step {
	return func(h *harness) { h.writes = append(h.writes, "-- "+label) }
}

func wait(d time.Duration) step {
	return func(h *harness) { h.now = h.now.Add(d) }
}

func tickNow() step {
	return func(h *harness) { h.m.tick(h.now) }
}

func closeConn() step {
	return func(h *harness) { h.m.close(h.now) }
}

func abortConn(err error) step {
	return func(h *harness) { h.m.abort(h.now, err) }
}

// expectAdmission records what the pool's slots publish.
func expectAdmission() step {
	return func(h *harness) {
		h.events = append(h.events,
			fmt.Sprintf("accepting=%t max=%d", h.m.accepting(), h.m.maxStreams()))
	}
}

// expectDeadline records the idle deadline, relative to the start.
func expectDeadline() step {
	return func(h *harness) {
		d := h.m.deadline()
		if d.IsZero() {
			h.events = append(h.events, "deadline none")
			return
		}
		h.events = append(h.events, "deadline "+d.Sub(_t0).String())
	}
}

// Requests, frames and stacks.

const _authority = "example.com"

func get(path string) *wire.Request {
	return &wire.Request{Method: "GET", Scheme: "https", Authority: _authority, Path: path}
}

func post(n int64) *wire.Request {
	return &wire.Request{
		Method:        "POST",
		Scheme:        "https",
		Authority:     _authority,
		Path:          "/upload",
		Body:          func() (io.ReadCloser, error) { return io.NopCloser(nil), nil },
		ContentLength: n,
	}
}

func fields(kv ...string) []wiredin.HeaderField {
	out := make([]wiredin.HeaderField, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, wiredin.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

func settings(kv ...uint32) inSettings {
	s := make([]wiredin.H2Setting, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		s = append(s, wiredin.H2Setting{ID: wiredin.H2SettingID(kv[i]), Value: kv[i+1]})
	}
	return inSettings{settings: s}
}

func head(id uint32, status string, end bool, kv ...string) inHeaders {
	return inHeaders{id: id, fields: append(fields(":status", status), fields(kv...)...), end: end}
}

func data(id uint32, n int, end bool) inData {
	return inData{id: id, data: bytes.Repeat([]byte("x"), n), length: uint32(n), end: end}
}

// The first two count-down PING payloads.
var (
	_countDown1 = [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	_countDown2 = [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe}
)

// plain returns the smallest valid stack, edited: .NET's pseudo order, no Huffman, no
// dynamic table, so header blocks read plainly.
func plain(edits ...func(*wiredin.H2Stack)) wiredin.H2Stack {
	s := wiredin.H2Stack{
		PseudoOrder: [4]wiredin.PseudoHeader{
			wiredin.PseudoMethod, wiredin.PseudoScheme, wiredin.PseudoAuthority,
			wiredin.PseudoPath,
		},
		HPACK: wiredin.HPACKPolicy{Huffman: wiredin.HuffmanNever, Insert: wiredin.InsertNone},
	}
	for _, edit := range edits {
		edit(&s)
	}
	return s
}

// script is one table case: a stack, the steps, and what the server and the streams see.
type script struct {
	name       string
	stack      wiredin.H2Stack
	give       []step
	want       []string // socket writes, frames joined by "; "
	wantEvents []string
}

func runScripts(t *testing.T, tests []script) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, tt.stack)
			h.run(tt.give...)
			assertLines(t, "writes", h.writes, tt.want)
			assertLines(t, "events", h.events, tt.wantEvents)
		})
	}
}

func assertLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\ngot:\n\t%s\nwant:\n\t%s", what,
			strings.Join(got, "\n\t"), strings.Join(want, "\n\t"))
	}
}
