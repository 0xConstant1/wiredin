package transcript

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
)

// HTTPConn is one connection as lab/httpprobe saw it, after TLS: the ALPN
// the hello offered and the protocol agreed, every HTTP/2 frame the client
// sent with its HPACK representations, the frames the server sent, each
// HTTP/1 request head, and how the connection closed.
type HTTPConn struct {
	Port     int           `json:"port"` // the probe's
	SNI      string        `json:"sni,omitempty"`
	Offered  []string      `json:"offered,omitempty"` // ALPN, as the hello listed it
	ALPN     string        `json:"alpn,omitempty"`    // agreed
	Resumed  bool          `json:"resumed,omitempty"` // the TLS session
	Remote   string        `json:"remote"`            // the client's address
	Accepted time.Time     `json:"accepted"`
	Frames   []ClientFrame `json:"frames,omitempty"`
	Server   []ServerFrame `json:"server,omitempty"`
	Requests []H1Request   `json:"requests,omitempty"`
	Close    HTTPClose     `json:"close"`
	// Page marks the connection that loaded the page a browser fetches the
	// probe's URLs from; it is not part of the client's run.
	Page bool `json:"page,omitempty"`
	// Records is the plaintext octets of each application-data record the
	// client sent, in order, as the probe read them.
	Records []int `json:"records,omitempty"`
	// Writes and KeepAlives come from the pcap (AttachCapture). Writes is
	// how many of Records each client socket write carried; KeepAlives is
	// each TCP keep-alive probe the client sent, as milliseconds since
	// either side last sent data.
	Writes     []int     `json:"writes,omitempty"`
	KeepAlives []float64 `json:"keepalives,omitempty"`
}

// HTTPTranscript is one client's connections to one HTTP probe, in the
// order the probe accepted them.
type HTTPTranscript struct {
	Client string     `json:"client"`
	Port   int        `json:"port"`
	Conns  []HTTPConn `json:"conns"`
}

// H2Frame is an HTTP/2 frame header and its decoded payload. Type is the
// RFC 9113 name ("DATA", "WINDOW_UPDATE"); x/net names unknown types
// "UNKNOWN_FRAME_TYPE_<n>".
type H2Frame struct {
	Type      string       `json:"type"`
	Flags     uint8        `json:"flags,omitempty"`
	Stream    uint32       `json:"stream,omitempty"`
	Len       int          `json:"len"`                // payload octets, padding included
	Settings  []H2Setting  `json:"settings,omitempty"` // in wire order
	Increment uint32       `json:"increment,omitempty"`
	Priority  *H2Priority  `json:"priority,omitempty"` // PRIORITY, or HEADERS with the PRIORITY flag
	Ping      string       `json:"ping,omitempty"`     // hex
	Error     string       `json:"error,omitempty"`    // RST_STREAM and GOAWAY: the code's name
	Last      uint32       `json:"last_stream,omitempty"`
	Debug     string       `json:"debug,omitempty"` // GOAWAY
	Promised  uint32       `json:"promised,omitempty"`
	Fault     string       `json:"fault,omitempty"`  // Type "FAULT": the malformed frames the probe sent, by name
	Fields    []HPACKField `json:"fields,omitempty"` // the block a HEADERS, PUSH_PROMISE or CONTINUATION frame ends
}

type H2Setting struct {
	ID    uint16 `json:"id"`
	Value uint32 `json:"value"`
}

// H2Priority holds the wire weight, the weight minus one.
type H2Priority struct {
	Dep       uint32 `json:"dep"`
	Exclusive bool   `json:"exclusive,omitempty"`
	Weight    uint8  `json:"weight"`
}

// ClientFrame is a frame the client sent. ServerBytes is how many octets of
// HTTP/2 the server had written when the frame arrived, which places it
// among the ServerFrames.
type ClientFrame struct {
	At          float64 `json:"at"` // milliseconds since accept
	ServerBytes int64   `json:"server_bytes"`
	H2Frame
	HPACKError string `json:"hpack_error,omitempty"`
}

// ServerFrame is a frame the probe sent; End is the server's octet count
// once the write holding it finished.
type ServerFrame struct {
	At  float64 `json:"at"`
	End int64   `json:"end"`
	H2Frame
}

// H1Request is one HTTP/1 request: its head as sent, CRLFs included, and
// how its body was framed.
type H1Request struct {
	At          float64 `json:"at"`
	ServerBytes int64   `json:"server_bytes"`
	Head        string  `json:"head"`
	Body        string  `json:"body,omitempty"` // "length" or "chunked"; empty: no body
	BodyLen     int64   `json:"body_len,omitempty"`
	Chunks      []int   `json:"chunks,omitempty"` // chunked: each chunk's size
}

// HTTPClose is how the connection ended. How is "close_notify" or "fin"
// (the client closed, with or without a TLS close_notify), "reset", "error"
// (the client sent what the probe could not read; Err says what),
// "server" (the probe's behaviour closed it), "cap" (it outlived the probe's
// cap) or "shutdown".
type HTTPClose struct {
	How  string  `json:"how"`
	Err  string  `json:"err,omitempty"`
	At   float64 `json:"at"`
	Idle float64 `json:"idle"` // milliseconds since either side last sent a frame or message
}

// _masked are the fields whose values a caller supplies rather than the
// client stack, so they differ between clients that behave alike.
var _masked = map[string]bool{":authority": true, "host": true, "user-agent": true}

// NormalizeHTTP turns a capture into comparable steps (README: HTTP steps).
// Settings, stream ids, frame order, priority and HPACK representations stay
// exact; caller-supplied values are masked. WINDOW_UPDATEs and PINGs,
// whose number, size and placement follow read timing, collapse per run of
// them: a run's refills of each window become the smallest share of the
// window one refilled, and its PINGs a count and a gap bucket.
func NormalizeHTTP(c HTTPConn) []string {
	steps := []string{"alpn:" + strings.Join(c.Offered, ",")}
	if len(c.Offered) == 0 {
		steps[0] = "alpn:-"
	}
	for _, r := range c.Requests {
		steps = append(steps, h1Steps(r)...)
	}
	var grants map[int]bool
	if len(c.Frames) > 0 || len(c.Server) > 0 {
		n := newH2Normalizer(c)
		steps = append(steps, n.steps()...)
		grants = n.grants
	}
	steps = append(steps, writeSteps(c, grants)...)
	if s := keepAliveStep(c.KeepAlives); s != "" {
		steps = append(steps, s)
	}
	return append(steps, closeHTTPStep(c.Close))
}

func h1Steps(r H1Request) []string {
	head := strings.TrimSuffix(r.Head, "\n")
	head = strings.TrimSuffix(head, "\r")
	var steps []string
	for i, line := range strings.Split(head, "\n") {
		if line == "" || line == "\r" {
			continue
		}
		suffix := ""
		if !strings.HasSuffix(line, "\r") {
			suffix = " (lf)"
		}
		line = strings.TrimSuffix(line, "\r")
		if i == 0 {
			steps = append(steps, "c:h1 "+line+suffix)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if ok && _masked[strings.ToLower(name)] {
			value = " *"
		}
		steps = append(steps, "c:h1h "+name+":"+value+suffix)
	}
	switch r.Body {
	case "length":
		steps = append(steps, fmt.Sprintf("c:h1body length=%d", r.BodyLen))
	case "chunked":
		sizes := make([]string, len(r.Chunks))
		for i, n := range r.Chunks {
			sizes[i] = fmt.Sprint(n)
		}
		steps = append(steps, "c:h1body chunked="+strings.Join(sizes, ","))
	}
	return steps
}

func closeHTTPStep(c HTTPClose) string {
	how := c.How
	if how == "" {
		how = "none"
	}
	return "close:" + how + idleWords(c.Idle)
}

// h2Normalizer walks the client's frames in order, placing the server's
// frames the client reacts to among them by octet count.
type h2Normalizer struct {
	c       HTTPConn
	markers []ServerFrame
	data    []ServerFrame      // DATA, by End
	initial uint32             // the client's SETTINGS_INITIAL_WINDOW_SIZE
	conn    int64              // the connection window with the client's grants
	granted map[uint32]int64   // each stream's grants
	reset   map[uint32]bool    // streams the server reset
	waiting map[uint32]float64 // when the HEADERS came of streams without DATA yet

	out      []string
	refilled map[uint32]bool       // windows refilled at least once
	refills  map[uint32]*refillRun // the current run's, by stream
	pings    []ClientFrame
	pingIdle float64      // how long nothing was sent before the first of pings
	frame    int          // the index in c.Frames of the frame at hand
	grants   map[int]bool // the WINDOW_UPDATEs that were grants, by index
	long     map[uint32]*longBody
}

// longBody is a request body past _longBody. How it splits into frames, records and writes
// follows how fast the server and the socket take it, so it becomes one step.
type longBody struct {
	len     int64
	flags   uint8 // of all its DATA frames
	emitted bool
}

// longBodies returns the streams in frames whose request body is long.
func longBodies(frames []ClientFrame) map[uint32]*longBody {
	long := map[uint32]*longBody{}
	for _, f := range frames {
		if f.Type != "DATA" {
			continue
		}
		b := long[f.Stream]
		if b == nil {
			b = &longBody{}
			long[f.Stream] = b
		}
		b.len += int64(f.Len)
		b.flags |= f.Flags
	}
	maps.DeleteFunc(long, func(_ uint32, b *longBody) bool { return b.len <= _longBody })
	return long
}

// refillRun is a run of WINDOW_UPDATEs on one stream: the smallest, as a
// share of the window, and whether one exceeded the window, which only a
// client that grows its windows sends.
type refillRun struct {
	min  int64
	grow bool
}

const (
	_defaultWindow  = 65535
	_settingWindow  = 0x4
	_flagEndStream  = 0x1
	_flagAck        = 0x1
	_flagEndHeaders = 0x4
	_flagPadded     = 0x8
	// _lateBody is how long after its HEADERS a body's first DATA counts as
	// late, in milliseconds.
	_lateBody = 250.0
	// _longBody is the longest request body whose frames and writes are steps of their own:
	// HTTP/2's default window.
	_longBody = _defaultWindow
)

func newH2Normalizer(c HTTPConn) *h2Normalizer {
	n := &h2Normalizer{
		c: c, initial: _defaultWindow, conn: _defaultWindow,
		granted: map[uint32]int64{}, reset: map[uint32]bool{}, waiting: map[uint32]float64{}, refilled: map[uint32]bool{},
		refills: map[uint32]*refillRun{}, grants: map[int]bool{},
		long: longBodies(c.Frames),
	}
	for _, f := range c.Server {
		switch f.Type {
		case "DATA":
			n.data = append(n.data, f)
		case "SETTINGS":
			if f.Flags&_flagAck == 0 {
				n.markers = append(n.markers, f)
			}
		case "RST_STREAM":
			n.reset[f.Stream] = true
			n.markers = append(n.markers, f)
		case "GOAWAY", "PUSH_PROMISE", "FAULT":
			n.markers = append(n.markers, f)
		}
	}
	return n
}

func (n *h2Normalizer) steps() []string {
	for i, f := range n.c.Frames {
		n.placeMarkers(f.ServerBytes)
		n.frame = i
		n.handle(f)
	}
	n.placeMarkers(math.MaxInt64)
	n.flushRun()
	return n.out
}

// placeMarkers emits the server frames written before a client frame that
// arrived when the server had sent upTo octets.
func (n *h2Normalizer) placeMarkers(upTo int64) {
	for len(n.markers) > 0 && n.markers[0].End <= upTo {
		n.flushRun()
		n.out = append(n.out, serverStep(n.markers[0]))
		n.markers = n.markers[1:]
	}
}

func serverStep(f ServerFrame) string {
	switch f.Type {
	case "SETTINGS":
		if f.Len%6 != 0 {
			return fmt.Sprintf("s:settings len=%d", f.Len)
		}
		return "s:settings " + settingsList(f.Settings, false)
	case "GOAWAY":
		return fmt.Sprintf("s:goaway last=%d %s", f.Last, f.Error)
	case "RST_STREAM":
		return fmt.Sprintf("s:rst s%d %s", f.Stream, f.Error)
	case "FAULT":
		return "s:fault " + f.Fault
	}
	return fmt.Sprintf("s:push_promise s%d promised=%d", f.Stream, f.Promised)
}

func (n *h2Normalizer) handle(f ClientFrame) {
	switch f.Type {
	case "SETTINGS":
		if f.Flags&_flagAck != 0 {
			return // when an ACK leaves is the client's read loop racing its writer
		}
		for _, s := range f.Settings {
			if s.ID == _settingWindow {
				n.initial = s.Value
			}
		}
		n.emit("c:settings " + settingsList(f.Settings, true))
	case "WINDOW_UPDATE":
		n.windowUpdate(f)
	case "PING":
		if f.Flags&_flagAck != 0 {
			n.emit("c:ping ack")
			return
		}
		if len(n.pings) == 0 {
			n.pingIdle = n.quiet(n.frame)
		}
		n.pings = append(n.pings, f)
	case "HEADERS":
		n.waiting[f.Stream] = f.At
		n.emit(fmt.Sprintf("c:headers s%d%s%s", f.Stream, flagWords(f.Flags, _flagEndStream|_flagEndHeaders|_flagPadded), priorityWords(f.Priority)))
		n.fields(f)
	case "CONTINUATION":
		n.emit(fmt.Sprintf("c:continuation s%d%s", f.Stream, flagWords(f.Flags, _flagEndHeaders)))
		n.fields(f)
	case "DATA":
		late := ""
		if at, ok := n.waiting[f.Stream]; ok && f.At-at > _lateBody {
			late = " late"
		}
		delete(n.waiting, f.Stream)
		size, flags := int64(f.Len), f.Flags
		if b := n.long[f.Stream]; b != nil {
			if b.emitted {
				return
			}
			b.emitted = true
			size, flags = b.len, b.flags
		}
		n.emit(fmt.Sprintf("c:data s%d len=%d%s%s", f.Stream, size, flagWords(flags, _flagEndStream|_flagPadded), late))
	case "PRIORITY":
		n.emit(fmt.Sprintf("c:priority s%d%s", f.Stream, priorityWords(f.Priority)))
	case "RST_STREAM":
		n.emit(fmt.Sprintf("c:rst s%d %s", f.Stream, f.Error))
	case "GOAWAY":
		step := fmt.Sprintf("c:goaway last=%d %s", f.Last, f.Error)
		if f.Debug != "" {
			step += fmt.Sprintf(" debug=%q", f.Debug)
		}
		n.emit(step + idleWords(n.quiet(n.frame)))
	default:
		n.emit(fmt.Sprintf("c:%s s%d flags=0x%02x len=%d", strings.ToLower(f.Type), f.Stream, f.Flags, f.Len))
	}
}

func (n *h2Normalizer) emit(step string) {
	n.flushRun()
	n.out = append(n.out, step)
}

func (n *h2Normalizer) fields(f ClientFrame) {
	for _, h := range f.Fields {
		n.out = append(n.out, "c:hf "+fieldWords(h))
	}
	if f.HPACKError != "" {
		n.out = append(n.out, "c:hpack-error")
	}
}

// windowUpdate is a grant (the client's own choice, exact) or a refill
// (part of the run). Until a window's first refill, an update that raises
// it by more than has reached it is a grant: a client that grows a stream's
// window on opening it races the response's first DATA, so whether a few
// octets arrived first must not matter. Updates on a stream the server
// reset are dropped; whether one leaves before the client reads the reset
// is a race. So are refills of a stream whose whole response fit in its
// window: a client that returns window as its reader consumes the body
// (Chrome) sends one only when the reader keeps ahead of END_STREAM.
func (n *h2Normalizer) windowUpdate(f ClientFrame) {
	if n.reset[f.Stream] {
		return
	}
	if !n.refilled[f.Stream] && int64(f.Increment) > n.sent(f.Stream, f.ServerBytes) {
		if f.Stream == 0 {
			n.conn += int64(f.Increment)
		}
		n.granted[f.Stream] += int64(f.Increment)
		n.grants[n.frame] = true
		n.emit(fmt.Sprintf("c:wu s%d +%d", f.Stream, f.Increment))
		return
	}
	n.refilled[f.Stream] = true
	if f.Stream != 0 && n.sent(f.Stream, math.MaxInt64) <= int64(n.initial)+n.granted[f.Stream] {
		return
	}
	window := int64(n.initial)
	if f.Stream == 0 {
		window = n.conn
	}
	r := n.refills[f.Stream]
	if r == nil {
		r = &refillRun{min: math.MaxInt64}
		n.refills[f.Stream] = r
	}
	r.min = min(r.min, percentBucket(int64(f.Increment), window))
	r.grow = r.grow || int64(f.Increment) > window
}

// sent is the flow-controlled octets the server had sent on a stream (all
// streams for 0) when it had written upTo octets in all.
func (n *h2Normalizer) sent(stream uint32, upTo int64) int64 {
	var sum int64
	for _, d := range n.data {
		if d.End > upTo {
			break
		}
		if stream == 0 || d.Stream == stream {
			sum += int64(d.Len)
		}
	}
	return sum
}

// percentBucket rounds used/window to the nearest 10%, in percent.
func percentBucket(used, window int64) int64 {
	if window <= 0 {
		return 100
	}
	return int64(math.Round(float64(used)*10/float64(window))) * 10
}

func (n *h2Normalizer) flushRun() {
	for _, id := range slices.Sorted(maps.Keys(n.refills)) {
		r := n.refills[id]
		step := fmt.Sprintf("c:wu s%d used=%d%%", id, r.min)
		if r.grow {
			step += " grow"
		}
		n.out = append(n.out, step)
	}
	clear(n.refills)
	if len(n.pings) > 0 {
		n.out = append(n.out, pingStep(n.pings, n.pingIdle))
		n.pings = nil
	}
}

// quiet is how long the connection had been silent when the client's frame
// i arrived, in milliseconds.
func (n *h2Normalizer) quiet(i int) float64 {
	at, last := n.c.Frames[i].At, 0.0
	if i > 0 {
		last = n.c.Frames[i-1].At
	}
	for _, s := range n.c.Server {
		if s.At > at {
			break
		}
		last = max(last, s.At)
	}
	return at - last
}

// idleWords is how long a silence lasted, when long enough to be a timer's.
func idleWords(ms float64) string {
	if ms < idleAfter {
		return ""
	}
	return fmt.Sprintf(" idle=%.0fs", ms/1000)
}

// pingStep is a run's PINGs: how many, how long the connection had been
// silent, the longest gap between two, and how their payloads run.
func pingStep(pings []ClientFrame, idle float64) string {
	step := fmt.Sprintf("c:ping n=%d", len(pings)) + idleWords(idle)
	var gap float64
	for i := 1; i < len(pings); i++ {
		gap = max(gap, pings[i].At-pings[i-1].At)
	}
	if len(pings) > 1 {
		step += " gap=" + gapBucket(gap)
	}
	return step + " p=" + payloadRun(pings)
}

func gapBucket(ms float64) string {
	for _, b := range []struct {
		below float64
		name  string
	}{{below: 10, name: "<10ms"}, {below: 100, name: "<100ms"}, {below: 1000, name: "<1s"}, {below: 10000, name: "<10s"}} {
		if ms < b.below {
			return b.name
		}
	}
	return fmt.Sprintf("%.0fs", ms/1000)
}

// payloadRun is "zero" when every payload is zero, "down" or "up" when each
// is the previous one minus or plus one (as a big-endian integer), else
// "other".
func payloadRun(pings []ClientFrame) string {
	vals := make([]uint64, len(pings))
	zero := true
	for i, p := range pings {
		b, err := hex.DecodeString(p.Ping)
		if err != nil || len(b) != 8 {
			return "other"
		}
		vals[i] = binary.BigEndian.Uint64(b)
		zero = zero && vals[i] == 0
	}
	if zero {
		return "zero"
	}
	if len(vals) == 1 {
		return "other"
	}
	down, up := true, true
	for i := 1; i < len(vals); i++ {
		down = down && vals[i] == vals[i-1]-1
		up = up && vals[i] == vals[i-1]+1
	}
	switch {
	case down:
		return "down"
	case up:
		return "up"
	}
	return "other"
}

// settingsList writes id=value in wire order. GREASE ids (0x?a?a) and, for
// the client, their random values become "grease".
func settingsList(s []H2Setting, client bool) string {
	parts := make([]string, len(s))
	for i, e := range s {
		if client && e.ID&0x0f0f == 0x0a0a {
			parts[i] = "grease"
			continue
		}
		parts[i] = fmt.Sprintf("%d=%d", e.ID, e.Value)
	}
	return strings.Join(parts, ",")
}

func flagWords(flags, known uint8) string {
	var b strings.Builder
	for _, f := range []struct {
		bit  uint8
		name string
	}{{bit: _flagEndStream, name: "end_stream"}, {bit: _flagEndHeaders, name: "end_headers"}, {bit: _flagPadded, name: "padded"}} {
		if known&f.bit != 0 && flags&f.bit != 0 {
			b.WriteString(" " + f.name)
		}
	}
	return b.String()
}

func priorityWords(p *H2Priority) string {
	if p == nil {
		return ""
	}
	s := fmt.Sprintf(" dep=%d w=%d", p.Dep, p.Weight)
	if p.Exclusive {
		s += " excl"
	}
	return s
}

// fieldWords is one HPACK representation: "idx:2 :method=GET",
// "inc:1 :authority=* h=v", "noidx x-custom=1 h=nv", "size=0".
func fieldWords(h HPACKField) string {
	if h.Rep == RepSizeUpdate {
		return fmt.Sprintf("size=%d", h.Size)
	}
	rep := map[HPACKRep]string{RepIndexed: "idx", RepIncremental: "inc", RepWithout: "noidx", RepNever: "never"}[h.Rep]
	if h.Index > 0 {
		rep += fmt.Sprintf(":%d", h.Index)
	}
	value := h.Value
	if _masked[h.Name] {
		value = "*"
	}
	s := rep + " " + h.Name + "=" + value
	switch {
	case h.HuffmanName && h.HuffmanValue:
		s += " h=nv"
	case h.HuffmanName:
		s += " h=n"
	case h.HuffmanValue:
		s += " h=v"
	}
	return s
}
