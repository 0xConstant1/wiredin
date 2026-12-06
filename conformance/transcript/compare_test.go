package transcript

import (
	"reflect"
	"testing"
)

func app(dir string, n int) []Event {
	var evs []Event
	for range n {
		evs = append(evs, Event{Dir: dir, Kind: "record", Type: 23, Len: 30})
	}
	return evs
}

func steps(evs []Event, close string) []string {
	return Normalize(Transcript{Conns: []Conn{{Events: evs, Close: close}}}).Conns[0].Steps
}

func TestNormalizeAppDataIsOneStep(t *testing.T) {
	var evs []Event
	for _, r := range []struct {
		dir string
		n   int
	}{{"c", 5}, {"s", 3}, {"c", 2}, {"s", 7}, {"c", 1}} {
		evs = append(evs, app(r.dir, r.n)...)
	}
	evs = append(evs, Event{Dir: "c", Kind: "fin"})
	got := steps(evs, "c-fin")
	want := []string{"app", "close:prompt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNormalizeWrites(t *testing.T) {
	evs := []Event{
		{Dir: "c", Kind: "write", Len: 300},
		{Dir: "c", Kind: "record", Type: 22, Len: 295},
		{Dir: "c", Kind: "hs", Type: 1},
		{Dir: "c", Kind: "write", Len: 80},
		{Dir: "c", Kind: "ccs"},
		{Dir: "c", Kind: "record", Type: 23, Len: 69},
		{Dir: "c", Kind: "write", Len: 40}, // after the first app record: not a step
		{Dir: "c", Kind: "record", Type: 23, Len: 35},
	}
	got := steps(evs, "none")
	want := []string{"c:w[22]", "c:hs1", "c:w[20 23]", "c:ccs", "app", "close:none"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNormalizeAlertsAndEncrypted(t *testing.T) {
	evs := []Event{
		{Dir: "s", Kind: "ccs"},
		{Dir: "s", Kind: "enc", Type: 22, Len: 40},
		{Dir: "c", Kind: "alert", Level: 2, Type: 40},
	}
	evs = append(evs, app("s", 2)...)
	evs = append(evs, Event{Dir: "s", Kind: "enc", Type: 21, Len: 26}, Event{Dir: "s", Kind: "rst"})
	got := steps(evs, "s-rst")
	want := []string{"s:ccs", "s:rec22", "c:alert2.40", "app", "s:rec21", "close:prompt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func shape(conns ...[]string) Shape {
	var s Shape
	for _, c := range conns {
		s.Conns = append(s.Conns, ConnShape{Steps: c})
	}
	return s
}

func TestCompareEqual(t *testing.T) {
	a := shape([]string{"c:hs1", "s:hs2", "close:c-fin"})
	if d := Compare(a, a); len(d) != 0 {
		t.Fatalf("diffs: %v", d)
	}
}

func TestCompareAlertDiff(t *testing.T) {
	ref := shape([]string{"c:hs1", "c:alert2.40", "close:c-fin"})
	got := shape([]string{"c:hs1", "c:alert2.71", "close:c-fin"})
	want := []Diff{{Conn: 0, Step: 1, Want: "c:alert2.40", Got: "c:alert2.71"}}
	if d := Compare(ref, got); !reflect.DeepEqual(d, want) {
		t.Fatalf("diffs: %v", d)
	}
}

func TestCompareExtraConn(t *testing.T) {
	ref := shape([]string{"c:hs1"})
	got := shape([]string{"c:hs1"}, []string{"c:hs1", "close:c-fin"})
	d := Compare(ref, got)
	if len(d) != 2 || d[0] != (Diff{Conn: 1, Step: 0, Want: "", Got: "c:hs1"}) {
		t.Fatalf("diffs: %v", d)
	}
}

func TestNormalizeCleartextAfterTLS13CCS(t *testing.T) {
	evs := []Event{
		{Dir: "c", Kind: "write", Len: 130},
		{Dir: "c", Kind: "ccs"},
		{Dir: "c", Kind: "record", Type: 22, Len: 124},
		{Dir: "c", Kind: "hs", Type: 1},
	}
	got := steps(evs, "none")
	want := []string{"c:w[20 22]", "c:ccs", "c:hs1", "close:none"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNormalizeClosePrompt(t *testing.T) {
	evs := []Event{
		{Dir: "c", Kind: "write", At: 0},
		{Dir: "s", Kind: "rst", At: 10},
	}
	if got := steps(evs, "s-rst"); !reflect.DeepEqual(got, []string{"c:w[]", "close:prompt"}) {
		t.Fatalf("got %v", got)
	}
}

func TestNormalizeCloseIdle(t *testing.T) {
	evs := []Event{
		{Dir: "s", Kind: "write", At: 0},
		{Dir: "c", Kind: "fin", At: 100000},
		{Dir: "s", Kind: "fin", At: 100500},
	}
	if got := steps(evs, "c-fin"); !reflect.DeepEqual(got, []string{"s:w[]", "close:c-idle"}) {
		t.Fatalf("got %v", got)
	}
	if got := steps(nil, "none"); !reflect.DeepEqual(got, []string{"close:none"}) {
		t.Fatalf("none: got %v", got)
	}
}

func TestNormalizeSortsClosingAlerts(t *testing.T) {
	a := []Event{
		{Dir: "s", Kind: "write", Len: 31},
		{Dir: "s", Kind: "enc", Type: 21},
		{Dir: "c", Kind: "enc", Type: 21},
	}
	b := []Event{
		{Dir: "c", Kind: "enc", Type: 21},
		{Dir: "s", Kind: "write", Len: 31},
		{Dir: "s", Kind: "enc", Type: 21},
	}
	if x, y := steps(a, "none"), steps(b, "none"); !reflect.DeepEqual(x, y) {
		t.Fatalf("%v != %v", x, y)
	}
}

func TestNormalizeAppOnlyWrites(t *testing.T) {
	a := []Event{
		{Dir: "s", Kind: "write"}, {Dir: "s", Kind: "record", Type: 23},
		{Dir: "c", Kind: "write"}, {Dir: "c", Kind: "record", Type: 23}, {Dir: "c", Kind: "record", Type: 23},
	}
	b := []Event{
		{Dir: "c", Kind: "write"}, {Dir: "c", Kind: "record", Type: 23},
		{Dir: "s", Kind: "write"}, {Dir: "s", Kind: "record", Type: 23},
	}
	if x, y := steps(a, "none"), steps(b, "none"); !reflect.DeepEqual(x, []string{"app", "close:none"}) || !reflect.DeepEqual(y, x) {
		t.Fatalf("%v, %v", x, y)
	}
	c := []Event{{Dir: "c", Kind: "write"}, {Dir: "c", Kind: "ccs"}, {Dir: "c", Kind: "record", Type: 23}, {Dir: "c", Kind: "record", Type: 23}}
	if got := steps(c, "none"); got[0] != "c:w[20 23]" {
		t.Fatalf("got %v", got)
	}
}
