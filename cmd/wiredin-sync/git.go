package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// goDir is the Go clone: $WIREDIN_SYNC_GO, or wiredin-sync/go in the user cache.
func goDir() string {
	if d := os.Getenv("WIREDIN_SYNC_GO"); d != "" {
		return d
	}
	c, err := os.UserCacheDir()
	if err != nil {
		c = os.TempDir()
	}
	return filepath.Join(c, "wiredin-sync", "go")
}

// git runs git in dir and returns its trimmed stdout.
func git(dir string, args ...string) (string, error) {
	return gitIn(dir, nil, args...)
}

func gitIn(dir string, stdin []byte, args ...string) (string, error) {
	return gitEnv(dir, nil, stdin, args...)
}

// gitEnv runs git with extra environment variables and optional stdin.
func gitEnv(dir string, env []string, stdin []byte, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s (in %s): %v: %s", strings.Join(args, " "), dir, err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}
