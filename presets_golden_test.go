package wiredin

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"slices"
	"testing"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/presets-golden")

// TestPresetsGolden pins every preset file's spec, stack, HTTP stack and the
// hello it sends, so that a pinned version keeps sending what it sent, whether a
// preset file or the code changes. A new preset file needs its snapshot
// written with -update-golden; wiredin-release diffs the snapshots between
// releases to list the pins whose hello changed.
func TestPresetsGolden(t *testing.T) {
	for browser, files := range presetFiles() {
		for _, f := range files {
			oldest := slices.MinFunc(f.versions, compareVersions)
			got := goldenPreset(t, f.profile(oldest))
			path := "testdata/presets-golden/" + browser + "-" + oldest + ".json"
			if *updateGolden {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("%v; run go test -run TestPresetsGolden -update-golden", err)
				continue
			}
			if !bytes.Equal(got, bytes.ReplaceAll(want, []byte("\r"), nil)) {
				t.Errorf("%s-%s differs from %s:\n%s", browser, oldest, path, got)
			}
		}
	}
}

func goldenPreset(t *testing.T, p Profile) []byte {
	t.Helper()
	s := p.Spec()
	if s.ShuffleExtensions {
		s.Extensions = sortShuffled(s.Extensions)
	}
	spec, err := MarshalSpecJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	// The HTTP stack is written as an object, so a change to a built-in shows here.
	var http json.RawMessage
	if !reflect.DeepEqual(p.HTTP, HTTPStack{}) {
		if http, err = marshalHTTPObject(p.HTTP); err != nil {
			t.Fatal(err)
		}
	}
	out, err := json.MarshalIndent(struct {
		Spec  json.RawMessage
		Hello json.RawMessage
		Stack Stack
		HTTP  json.RawMessage `json:",omitempty"`
	}{spec, goldenHello(t, p), p.Stack, http}, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// goldenHello is the first ClientHello p sends, parsed back, with
// placeholders for the GREASE ECH payload length and cipher suite each
// connection draws.
func goldenHello(t *testing.T, p Profile) json.RawMessage {
	t.Helper()
	var msg []byte
	if hasExtension[*QUICTransportParametersExtension](p.Spec()) {
		msg = captureQUICHello(t, p)
	} else {
		msg = captureHello(t, p, "example.com")
	}
	s, err := ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range s.Extensions {
		if x, ok := e.(*GREASEECHExtension); ok {
			x.PayloadLengths, x.CipherSuites = []uint16{1}, []HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}}
		}
	}
	if p.Spec().ShuffleExtensions {
		s.Extensions = sortShuffled(s.Extensions)
	}
	b, err := MarshalSpecJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func captureQUICHello(t *testing.T, p Profile) []byte {
	t.Helper()
	q, err := QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "example.com"}}, p)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.SetTransportParameters([]byte{0x01, 0x02, 0x67, 0x10}) // max_idle_timeout 10000
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for e := q.NextEvent(); e.Kind != tls.QUICNoEvent; e = q.NextEvent() {
		if e.Kind == tls.QUICWriteData {
			return e.Data
		}
	}
	t.Fatal("no ClientHello")
	return nil
}

// sortShuffled orders the extensions Chrome shuffles by ID, leaving GREASE,
// padding and pre_shared_key where they are.
func sortShuffled(exts []Extension) []Extension {
	var idx []int
	var movable []Extension
	for i, e := range exts {
		switch e.(type) {
		case *GREASEExtension, *PaddingExtension, *PreSharedKeyExtension:
		default:
			idx = append(idx, i)
			movable = append(movable, e)
		}
	}
	movable = sortedByID(movable)
	out := append([]Extension(nil), exts...)
	for k, i := range idx {
		out[i] = movable[k]
	}
	return out
}
