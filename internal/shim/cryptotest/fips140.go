// Package cryptotest stands in for crypto/internal/cryptotest's FIPS 140
// helpers, on crypto/fips140.
package cryptotest

import (
	"crypto/fips140"
	"errors"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/internal/shim/testenv"
)

// supported is crypto/internal/fips140.Supported's platform rule; the
// purego, ASAN and BoringCrypto rules cannot be seen from outside.
func supported() error {
	switch {
	case runtime.GOARCH == "wasm",
		runtime.GOOS == "windows" && runtime.GOARCH == "386",
		runtime.GOOS == "openbsd",
		runtime.GOOS == "aix":
		return errors.New("FIPS 140-3 mode is not supported on " + runtime.GOOS + "-" + runtime.GOARCH)
	}
	return nil
}

func MustSupportFIPS140(tb testing.TB) {
	tb.Helper()
	if err := supported(); err != nil {
		tb.Skipf("test requires FIPS 140 mode: %v", err)
	}
}

// MustMinimumFIPS140ModuleVersion skips the test if compiled against a lower
// minor version of the FIPS 140-3 module than min (such as "v1.26.0").
func MustMinimumFIPS140ModuleVersion(tb testing.TB, min string) {
	tb.Helper()
	if fips140.Version() == "latest" {
		return
	}
	if parseFIPS140MinorVersion(tb, fips140.Version()) < parseFIPS140MinorVersion(tb, min) {
		tb.Skipf("test requires FIPS 140-3 module %s or later", min)
	}
}

func parseFIPS140MinorVersion(tb testing.TB, version string) int {
	tb.Helper()
	v, ok := strings.CutPrefix(version, "v1.")
	if !ok {
		tb.Fatalf("unexpected FIPS 140 version format: %q", version)
	}
	v, _, ok = strings.Cut(v, ".")
	if !ok {
		tb.Fatalf("unexpected FIPS 140 version format: %q", version)
	}
	i, err := strconv.Atoi(v)
	if err != nil {
		tb.Fatalf("unexpected FIPS 140 version format %q: %v", version, err)
	}
	return i
}

func RerunWithFIPS140Enabled(t *testing.T) { rerun(t, "on") }

func RerunWithFIPS140Enforced(t *testing.T) { rerun(t, "only") }

func rerun(t *testing.T, mode string) {
	t.Helper()
	MustSupportFIPS140(t)
	nameRegex := "^" + regexp.QuoteMeta(t.Name()) + "$"
	cmd := testenv.Command(t, testenv.Executable(t), "-test.run="+nameRegex, "-test.v")
	cmd.Env = append(cmd.Environ(), "GODEBUG=fips140="+mode)
	out, err := cmd.CombinedOutput()
	t.Logf("running with GODEBUG=fips140=%s:\n%s", mode, out)
	if err != nil {
		t.Errorf("fips140=%s subprocess failed: %v", mode, err)
	}
}
