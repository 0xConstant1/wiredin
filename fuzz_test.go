package wiredin

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// watchdog panics if the input takes longer than two seconds: Go's fuzzer has
// no per-input timeout, so a hang would otherwise just stall it.
func watchdog() (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			panic("the input hangs")
		}
	}()
	return func() { close(done) }
}

func FuzzParseClientHello(f *testing.F) {
	files, _ := filepath.Glob("testdata/*/*.hex")
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		defer watchdog()()
		JA3(raw)
		JA4(raw)
		spec, err := ParseClientHello(raw)
		if err != nil {
			return
		}
		j, err := MarshalSpecJSON(spec)
		if err != nil {
			return
		}
		back, err := UnmarshalSpecJSON(j)
		if err != nil {
			t.Fatalf("a parsed hello's JSON does not load: %v\n%s", err, j)
		}
		if j2, err := MarshalSpecJSON(back); err != nil || !bytes.Equal(j, j2) {
			t.Fatalf("JSON does not round-trip: %v\n%s\n%s", err, j, j2)
		}
	})
}

func FuzzUnmarshalSpecJSON(f *testing.F) {
	f.Add([]byte(`{}`))
	for _, p := range []func() Profile{Chrome, Firefox, Safari, Android} {
		j, err := MarshalSpecJSON(p().Spec())
		if err != nil {
			f.Fatal(err)
		}
		f.Add(j)
	}
	f.Fuzz(func(t *testing.T, j []byte) {
		defer watchdog()()
		spec, err := UnmarshalSpecJSON(j)
		if err != nil {
			return
		}
		out, err := MarshalSpecJSON(spec)
		if err != nil {
			return
		}
		back, err := UnmarshalSpecJSON(out)
		if err != nil {
			t.Fatalf("a loaded spec's JSON does not load: %v\n%s", err, out)
		}
		if out2, err := MarshalSpecJSON(back); err != nil || !bytes.Equal(out, out2) {
			t.Fatalf("JSON does not round-trip: %v\n%s\n%s", err, out, out2)
		}
	})
}
