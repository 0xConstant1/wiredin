package main

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/0xConstant1/wiredin"
)

//go:embed hellodump/main.go
var helloDump []byte

type renderedHello struct {
	Hello   string `json:"hello"`
	Shuffle bool   `json:"shuffle"`
}

// renderHellos returns the first ClientHello each pin sends with the code at
// rev, in a form that leaves out what varies per connection. Pins the code
// cannot render are left out; an error means none could be.
func renderHellos(repo, rev string, pins []string) (map[string]string, error) {
	if len(pins) == 0 {
		return map[string]string{}, nil
	}
	dir, err := os.MkdirTemp("", "wiredin-release-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "src")
	if _, err := gitOut(repo, "worktree", "add", "-q", "--detach", src, rev); err != nil {
		return nil, err
	}
	defer gitOut(repo, "worktree", "remove", "--force", src)
	dump := filepath.Join(src, "wiredin-release-hellodump")
	if err := os.MkdirAll(dump, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dump, "main.go"), helloDump, 0o644); err != nil {
		return nil, err
	}
	cmd := exec.Command("go", append([]string{"run", "./wiredin-release-hellodump"}, pins...)...)
	cmd.Dir = src
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("rendering the hellos at %s: %w", rev, err)
	}
	var raw map[string]renderedHello
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}
	hellos := map[string]string{}
	for pin, h := range raw {
		c, err := canonicalHello(h)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s at %s: %v\n", pin, rev, err)
			continue
		}
		hellos[pin] = c
	}
	return hellos, nil
}

// canonicalHello is h parsed by this release's code, with placeholders for
// the GREASE ECH payload length and cipher suite each connection draws, and
// with shuffled extensions sorted.
func canonicalHello(h renderedHello) (string, error) {
	msg, err := hex.DecodeString(h.Hello)
	if err != nil {
		return "", err
	}
	s, err := wiredin.ParseClientHello(msg)
	if err != nil {
		return "", err
	}
	for _, e := range s.Extensions {
		if x, ok := e.(*wiredin.GREASEECHExtension); ok {
			x.PayloadLengths, x.CipherSuites = []uint16{1}, []wiredin.HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}}
		}
	}
	if h.Shuffle {
		slices.SortStableFunc(s.Extensions, func(a, b wiredin.Extension) int {
			return int(a.ExtensionID()) - int(b.ExtensionID())
		})
	}
	b, err := wiredin.MarshalSpecJSON(s)
	return string(b), err
}
