package wiredin

import (
	"crypto/tls"
	"reflect"
	"slices"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func seedOf(b byte) Seed {
	var s Seed
	s[0] = b
	return s
}

func TestRandomizedDeterministic(t *testing.T) {
	a, b := Randomized(seedOf(1), true).Spec(), Randomized(seedOf(1), true).Spec()
	if !reflect.DeepEqual(a, b) {
		t.Error("one seed gives two specs")
	}
	if reflect.DeepEqual(a, Randomized(seedOf(2), true).Spec()) {
		t.Error("two seeds give one spec")
	}
	if _, err := NewSeed(); err != nil {
		t.Fatal(err)
	}
}

func TestRandomizedHandshakes(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} })
	for i := range 64 {
		for _, alpn := range []bool{false, true} {
			prof := Randomized(seedOf(byte(i)), alpn)
			c, err := dialPeer(t, p, nil, prof)
			if err != nil {
				j, _ := MarshalSpecJSON(prof.Spec())
				t.Fatalf("seed %d alpn %v: %v\n%s", i, alpn, err, j)
			}
			echo(t, c)
			c.Close()
		}
	}
}

func TestRandomizedALPN(t *testing.T) {
	for i := range 16 {
		for _, alpn := range []bool{false, true} {
			var got []string
			found := false
			for _, e := range Randomized(seedOf(byte(i)), alpn).Spec().Extensions {
				if x, ok := e.(*ALPNExtension); ok {
					found, got = true, x.Protocols
				}
			}
			if found != alpn || (alpn && !slices.Equal(got, []string{"h2", "http/1.1"})) {
				t.Errorf("seed %d alpn %v: ALPN %v %v", i, alpn, found, got)
			}
		}
	}
}

func TestRandomizedVaries(t *testing.T) {
	shapes := map[string]bool{}
	for i := range 16 {
		j, err := MarshalSpecJSON(Randomized(seedOf(byte(i)), true).Spec())
		if err != nil {
			t.Fatal(err)
		}
		shapes[string(j)] = true
	}
	if len(shapes) < 16 {
		t.Errorf("16 seeds give %d shapes", len(shapes))
	}
}
