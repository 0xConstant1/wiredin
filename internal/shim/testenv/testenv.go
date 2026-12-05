// Package testenv stands in for the parts of internal/testenv that
// crypto/tls's tests call.
package testenv

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func Builder() string { return os.Getenv("GO_BUILDER_NAME") }

// SetGODEBUG appends v to the GODEBUG environment variable for the
// duration of the test.
func SetGODEBUG(t testing.TB, v string) {
	t.Helper()
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+","+v)
}

// MustHaveSource is a no-op: the mirror's tests always run from source.
func MustHaveSource(t testing.TB) {}

func MustHaveExternalNetwork(t testing.TB) {
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Helper()
		t.Skipf("skipping test: no external network on %s", runtime.GOOS)
	}
	if testing.Short() {
		t.Helper()
		t.Skipf("skipping test: no external network in -short mode")
	}
}

func CPUIsSlow() bool {
	switch runtime.GOARCH {
	case "arm", "mips", "mipsle", "mips64", "mips64le", "wasm":
		return true
	}
	return false
}

func MustHaveExec(t testing.TB) {
	switch runtime.GOOS {
	case "js", "wasip1", "ios":
		t.Helper()
		t.Skipf("skipping test: cannot exec subprocess on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

func MustHaveExecPath(t testing.TB, path string) {
	MustHaveExec(t)
	if _, err := exec.LookPath(path); err != nil {
		t.Helper()
		t.Skipf("skipping test: %s: %s", path, err)
	}
}

// GoToolPath is the go command of the toolchain running the test.
func GoToolPath(t testing.TB) string {
	MustHaveExec(t)
	exe := "go"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if p := filepath.Join(runtime.GOROOT(), "bin", exe); fileExists(p) {
		return p
	}
	p, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("skipping test: go command not found: %v", err)
	}
	return p
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func Executable(t testing.TB) string {
	MustHaveExec(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}
	return exe
}

// CleanCmdEnv sets cmd's environment without GODEBUG and GOTRACEBACK.
func CleanCmdEnv(cmd *exec.Cmd) *exec.Cmd {
	if cmd.Env != nil {
		panic("environment already set")
	}
	for _, env := range cmd.Environ() {
		if strings.HasPrefix(env, "GODEBUG=") || strings.HasPrefix(env, "GOTRACEBACK=") {
			continue
		}
		cmd.Env = append(cmd.Env, env)
	}
	return cmd
}

// Command is exec.Command, killed before the test's deadline.
func Command(t testing.TB, name string, args ...string) *exec.Cmd {
	t.Helper()
	MustHaveExec(t)
	ctx := context.Background()
	if d, ok := t.(interface{ Deadline() (time.Time, bool) }); ok {
		if td, ok := d.Deadline(); ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, td.Add(-time.Until(td)/10))
			t.Cleanup(cancel)
		}
	}
	return exec.CommandContext(ctx, name, args...)
}
