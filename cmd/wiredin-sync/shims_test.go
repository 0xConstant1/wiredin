package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestShimDrift(t *testing.T) {
	g := newFakeGo(t)
	g.commit("Go|go@x", "add x", map[string]string{"src/internal/x/x.go": "package x\n"})
	g.git("tag", "go1.0")
	sum := sha256.Sum256([]byte("package x\n"))
	r := newFakeGo(t)
	put(t, r.dir, map[string]string{
		"upstream/VERSION": "go1.0\n",
		"upstream/shims.txt": "# shim go-path sha256\ninternal/shim/x src/internal/x/x.go " + hex.EncodeToString(sum[:]) + "\n" +
			"internal/shim/y src/internal/x/x.go 00\n",
	})
	ps, err := CheckShims(r.dir, g.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].File != "internal/shim/y" || !strings.Contains(ps[0].Msg, "src/internal/x/x.go") {
		t.Fatalf("%v", ps)
	}
}
