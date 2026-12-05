package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckShims reports shims whose Go source changed since they were written:
// upstream/shims.txt has "<shim dir> <path in Go's tree> <sha256>", hashed at
// upstream/VERSION.
func CheckShims(repo, goDir string) ([]Problem, error) {
	v, err := os.ReadFile(filepath.Join(repo, "upstream", "VERSION"))
	if err != nil {
		return nil, err
	}
	tag := strings.TrimSpace(string(v))
	lines, err := readLines(filepath.Join(repo, "upstream", "shims.txt"))
	if err != nil {
		return nil, err
	}
	type shim struct{ dir, path, sum string }
	var shims []shim
	var paths []string
	for _, l := range lines {
		fs := strings.Fields(l)
		if len(fs) != 3 {
			return nil, fmt.Errorf("upstream/shims.txt: want <shim dir> <go path> <sha256>, got %q", l)
		}
		shims = append(shims, shim{fs[0], fs[1], fs[2]})
		paths = append(paths, fs[1])
	}
	if err := haveTag(goDir, tag); err != nil {
		return nil, err
	}
	srcs, err := readBlobs(goDir, tag, paths)
	if err != nil {
		return nil, err
	}
	var ps []Problem
	for _, s := range shims {
		sum := sha256.Sum256(srcs[s.path])
		if hex.EncodeToString(sum[:]) != s.sum {
			ps = append(ps, Problem{File: s.dir, Msg: fmt.Sprintf("%s changed in %s: review the shim, then update its hash in upstream/shims.txt", s.path, tag)})
		}
	}
	return ps, nil
}
