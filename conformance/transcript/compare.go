package transcript

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

// closeRace is how close two sides' closes must be to count as simultaneous.
const closeRace = 200.0 // milliseconds

// idleAfter is how long after the last write a close counts as an idle timeout.
const idleAfter = 1000.0 // milliseconds

// closing matches steps of an orderly close, whose order between the two
// sides is a race.
var closing = regexp.MustCompile(`^[cs]:(rec21|w\[21\]|alert1\.0)$`)

type Shape struct{ Conns []ConnShape }

type ConnShape struct {
	Steps []string
}

type Diff struct {
	Conn int
	Step int
	Want string
	Got  string
}

// Normalize keeps what a client stack decides and drops what varies between
// runs: lengths, and how application data interleaves (that is timing). All
// application data in a connection is one "app" step, where it first appears.
func Normalize(t Transcript) Shape {
	var s Shape
	for _, c := range t.Conns {
		s.Conns = append(s.Conns, ConnShape{Steps: normalizeConn(c)})
	}
	return s
}

func normalizeConn(c Conn) []string {
	var steps []string
	seenApp := map[string]bool{}
	app := false
	evs := c.Events
	for i, e := range evs {
		switch e.Kind {
		case "write":
			if seenApp[e.Dir] {
				continue
			}
			var types []string
			for _, f := range evs[i+1:] {
				if f.Dir != e.Dir {
					continue
				}
				if f.Kind == "write" {
					break
				}
				switch f.Kind {
				case "ccs":
					types = append(types, "20")
				case "alert":
					types = append(types, "21")
				case "record", "enc":
					t := fmt.Sprint(f.Type)
					if t == "23" && len(types) > 0 && types[len(types)-1] == "23" {
						continue // how many app records share a write is timing
					}
					types = append(types, t)
				}
			}
			if len(types) == 1 && types[0] == "23" {
				continue // so is which side's app data comes first
			}
			steps = append(steps, fmt.Sprintf("%s:w[%s]", e.Dir, strings.Join(types, " ")))
		case "hs":
			steps = append(steps, fmt.Sprintf("%s:hs%d", e.Dir, e.Type))
		case "alert":
			steps = append(steps, fmt.Sprintf("%s:alert%d.%d", e.Dir, e.Level, e.Type))
		case "ccs":
			steps = append(steps, e.Dir+":ccs")
		case "enc":
			steps = append(steps, fmt.Sprintf("%s:rec%d", e.Dir, e.Type))
		case "record":
			switch e.Type {
			case 23:
				seenApp[e.Dir] = true
				if !app {
					app = true
					steps = append(steps, "app")
				}
			case 21, 22:
				// Cleartext: its handshake messages and alerts are the steps.
			default:
				steps = append(steps, fmt.Sprintf("%s:rec%d", e.Dir, e.Type))
			}
		}
	}
	i := len(steps)
	for i > 0 && closing.MatchString(steps[i-1]) {
		i--
	}
	slices.Sort(steps[i:])
	return append(steps, closeStep(evs))
}

// closeStep is "prompt" when the connection closes within idleAfter of the
// last write: which side gets there first is then a race. A connection left
// idle names the side whose timeout closed it, or "both" when the two closes
// are within closeRace of each other.
func closeStep(evs []Event) string {
	last := 0.0
	first := map[string]float64{}
	for _, e := range evs {
		switch e.Kind {
		case "write":
			if len(first) == 0 {
				last = e.At
			}
		case "fin", "rst":
			if _, ok := first[e.Dir]; !ok {
				first[e.Dir] = e.At
			}
		}
	}
	c, hasC := first["c"]
	s, hasS := first["s"]
	switch {
	case !hasC && !hasS:
		return "close:none"
	case !hasS:
		s = math.Inf(1)
	case !hasC:
		c = math.Inf(1)
	}
	switch {
	case min(c, s)-last < idleAfter:
		return "close:prompt"
	case math.Abs(c-s) < closeRace:
		return "close:both-idle"
	case c < s:
		return "close:c-idle"
	}
	return "close:s-idle"
}

// Compare lines up connections and steps by position.
func Compare(ref, got Shape) []Diff {
	var diffs []Diff
	for i := range max(len(ref.Conns), len(got.Conns)) {
		var r, g []string
		if i < len(ref.Conns) {
			r = ref.Conns[i].Steps
		}
		if i < len(got.Conns) {
			g = got.Conns[i].Steps
		}
		for j := range max(len(r), len(g)) {
			var w, h string
			if j < len(r) {
				w = r[j]
			}
			if j < len(g) {
				h = g[j]
			}
			if w != h {
				diffs = append(diffs, Diff{Conn: i, Step: j, Want: w, Got: h})
			}
		}
	}
	return diffs
}
