package transcript

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// AttachCapture adds what the pcap saw of c's TCP connection: how the
// client's application-data records group into socket writes, and its TCP
// keep-alive probes. It reports whether the capture's records lined up
// with the probe's.
func AttachCapture(c *HTTPConn, p Conn) bool {
	c.KeepAlives = keepAlives(p.Events)
	c.Writes = recordWrites(c.Records, p.Events)
	return c.Writes != nil || len(c.Records) == 0
}

func keepAlives(events []Event) []float64 {
	var out []float64
	last := 0.0
	for _, e := range events {
		switch {
		case e.Kind == "write":
			last = e.At
		case e.Kind == "keepalive" && e.Dir == "c":
			out = append(out, e.At-last)
		}
	}
	return out
}

type rawRecord struct {
	typ, len   int
	start, end int // offsets in the client's byte stream
}

// recordWrites lines the client's records in the capture up with records,
// the plaintext the probe read, and returns how many of them each socket
// write carried. A record split over TCP segments joins them into one
// write: a client writes a record whole. It returns nil when the records
// do not line up: each must be its plaintext plus the same overhead.
func recordWrites(records []int, events []Event) []int {
	if len(records) == 0 {
		return nil
	}
	var (
		raw  []rawRecord
		segs []int // each segment's end offset
		at   int
	)
	for _, e := range events {
		if e.Dir != "c" {
			continue
		}
		n := 0
		switch e.Kind {
		case "write":
			end := e.Len
			if len(segs) > 0 {
				end += segs[len(segs)-1]
			}
			segs = append(segs, end)
		case "ccs":
			n = 1
		case "alert":
			n = 2
		case "record", "enc":
			n = e.Len
		}
		if n > 0 {
			raw = append(raw, rawRecord{typ: e.Type, len: n, start: at, end: at + 5 + n})
			at += 5 + n
		}
	}
	var app []rawRecord
	for _, r := range raw {
		if r.typ == 23 {
			app = append(app, r)
		}
	}
	// Under TLS 1.3 the client's Finished is the first record of type 23.
	for skip := 0; skip <= 1 && skip+len(records) <= len(app); skip++ {
		m := app[skip : skip+len(records)]
		if !sameOverhead(m, records) {
			continue
		}
		seg := func(off int) int {
			i, _ := slices.BinarySearch(segs, off)
			return i
		}
		var writes []int
		lastSeg := -1
		for _, r := range m {
			if first := seg(r.start + 1); len(writes) == 0 || first > lastSeg {
				writes = append(writes, 0)
			}
			writes[len(writes)-1]++
			lastSeg = seg(r.end)
		}
		return writes
	}
	return nil
}

func sameOverhead(raw []rawRecord, records []int) bool {
	o := raw[0].len - records[0]
	if o < 16 || o > 512 {
		return false
	}
	for i, r := range raw {
		if r.len-records[i] != o {
			return false
		}
	}
	return true
}

type piece struct {
	name string // "" for what the steps leave out
	size int
	long bool // part of a long body, whose records are left out too
}

// pieces is the client's plaintext as the probe parsed it, in order: the
// preface and each frame, or each HTTP/1 head and body. grants are the
// WINDOW_UPDATEs, by index in c.Frames, that the steps keep exact.
func pieces(c HTTPConn, grants map[int]bool) ([]piece, bool) {
	var ps []piece
	for _, r := range c.Requests {
		ps = append(ps, piece{name: "head", size: len(r.Head)})
		switch r.Body {
		case "length":
			ps = append(ps, bodyPiece(int(r.BodyLen)))
		case "chunked":
			n := len("0\r\n\r\n")
			for _, size := range r.Chunks {
				n += len(fmt.Sprintf("%x\r\n\r\n", size)) + size
			}
			ps = append(ps, bodyPiece(n))
		}
	}
	if len(c.Frames) > 0 {
		ps = append(ps, piece{name: "pre", size: 24})
	}
	long := longBodies(c.Frames)
	for i, f := range c.Frames {
		if f.Type == "STREAM_ERROR" {
			return nil, false // a frame the reader rejected, of unknown length
		}
		name := frameWord(f.H2Frame)
		if name == "wu" && !grants[i] {
			name = ""
		}
		if name == "data" && long[f.Stream] != nil {
			ps = append(ps, piece{size: 9 + f.Len, long: true})
			continue
		}
		ps = append(ps, piece{name: name, size: 9 + f.Len})
	}
	return ps, true
}

// bodyPiece is an HTTP/1 body of size octets on the wire.
func bodyPiece(size int) piece {
	if size > _longBody {
		return piece{size: size, long: true}
	}
	return piece{name: "body", size: size}
}

// frameWord names a frame in a write step. SETTINGS ACKs, PINGs and the
// refills among WINDOW_UPDATEs are left out: when they leave follows how
// the client reads.
func frameWord(f H2Frame) string {
	ack := f.Flags&_flagAck != 0
	switch f.Type {
	case "SETTINGS":
		if ack {
			return ""
		}
		return "settings"
	case "PING":
		return ""
	case "WINDOW_UPDATE":
		return "wu"
	case "HEADERS":
		return "headers"
	case "CONTINUATION":
		return "cont"
	case "RST_STREAM":
		return "rst"
	case "PRIORITY":
		return "prio"
	}
	return strings.ToLower(f.Type)
}

// writeSteps is how the client's plaintext grouped into TLS records and
// socket writes (README: HTTP steps): "c:w[pre+settings+wu headers]" is one
// write of two records, the first carrying the preface, SETTINGS and
// WINDOW_UPDATE and the second a HEADERS frame. Each piece is named in the
// record it ends in; "~" is a record nothing ends in.
func writeSteps(c HTTPConn, grants map[int]bool) []string {
	ps, ok := pieces(c, grants)
	if !ok || len(c.Writes) == 0 {
		return nil
	}
	names := make([][]string, len(c.Records))
	ends := make([]bool, len(c.Records))
	r, end, off := 0, c.Records[0], 0
	for _, p := range ps {
		off += p.size
		for r < len(c.Records) && off > end {
			ends[r] = ends[r] || p.long
			r++
			if r < len(c.Records) {
				end += c.Records[r]
			}
		}
		if r == len(c.Records) {
			break
		}
		ends[r] = true
		if p.name != "" {
			names[r] = append(names[r], p.name)
		}
	}
	var steps []string
	r = 0
	for _, n := range c.Writes {
		var recs []string
		for ; n > 0 && r < len(names); n, r = n-1, r+1 {
			switch {
			case len(names[r]) > 0:
				recs = append(recs, strings.Join(names[r], "+"))
			case !ends[r]:
				recs = append(recs, "~")
			}
		}
		if len(recs) > 0 {
			steps = append(steps, "c:w["+strings.Join(recs, " ")+"]")
		}
	}
	return steps
}

// keepAliveStep is "tcp:keepalive after=45s every=45s": how long the
// connection sat idle before the client's first TCP keep-alive probe, and
// the median time between probes.
func keepAliveStep(probes []float64) string {
	if len(probes) == 0 {
		return ""
	}
	step := fmt.Sprintf("tcp:keepalive after=%.0fs", probes[0]/1000)
	if len(probes) == 1 {
		return step
	}
	gaps := make([]float64, len(probes)-1)
	for i := range gaps {
		gaps[i] = probes[i+1] - probes[i]
	}
	slices.Sort(gaps)
	return step + fmt.Sprintf(" every=%.0fs", math.Round(gaps[len(gaps)/2]/1000))
}
