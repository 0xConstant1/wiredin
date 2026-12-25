package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
)

// TestMain lets the test binary stand in for a browser: with
// WIREDIN_FRESH_FAKE set it prints a version, or makes three connections to
// the URL it is given with wiredin's Chrome preset and waits to be stopped.
func TestMain(m *testing.M) {
	if os.Getenv("WIREDIN_FRESH_FAKE") == "" {
		os.Exit(m.Run())
	}
	for _, a := range os.Args[1:] {
		if a == "--version" {
			fmt.Println("Fake Browser 160.0.7500.1")
			os.Exit(0)
		}
		if dir, ok := strings.CutPrefix(a, "--user-data-dir="); ok {
			os.WriteFile(filepath.Join(dir, "VariationsSeedV2"), nil, 0o644)
		}
		if u, err := url.Parse(a); err == nil && u.Scheme == "https" {
			p, err := wiredin.Preset("chrome-159")
			if err != nil {
				panic(err)
			}
			for range 3 {
				c, err := net.Dial("tcp", u.Host)
				if err != nil {
					continue
				}
				uc, err := wiredin.UClient(c, &tls.Config{ServerName: u.Hostname()}, p)
				if err == nil {
					uc.Handshake()
				}
				c.Close()
			}
		}
	}
	time.Sleep(time.Hour)
}

func TestCapture(t *testing.T) {
	t.Setenv("WIREDIN_FRESH_FAKE", "1")
	out := t.TempDir()
	n, err := Capture(CaptureOptions{Browser: "chrome", Exe: os.Args[0], Out: out, Profiles: 2, Wait: 3 * time.Second, Warmup: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Errorf("%d hellos, want 6 (the warm-up launches' are dropped)", n)
	}
	v, _ := os.ReadFile(filepath.Join(out, "version.txt"))
	if strings.TrimSpace(string(v)) != "160.0.7500.1" {
		t.Errorf("version %q", v)
	}
	r, err := Update(repoFixture(t), "chrome", out)
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "added" {
		t.Errorf("update of the captures: %q", r.Outcome)
	}
}

func TestCaptureEndsEarly(t *testing.T) {
	t.Setenv("WIREDIN_FRESH_FAKE", "1")
	start := time.Now()
	n, err := Capture(CaptureOptions{Browser: "chrome", Exe: os.Args[0], Out: t.TempDir(), Profiles: 2, Wait: time.Minute, Warmup: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Errorf("%d hellos, want 6", n)
	}
	if d := time.Since(start); d > time.Minute {
		t.Errorf("took %v; the warm-up should end once the seed is saved and each launch once its hellos stop", d)
	}
}

func TestCaptureTabs(t *testing.T) {
	t.Setenv("WIREDIN_FRESH_FAKE", "1")
	n, err := Capture(CaptureOptions{Browser: "firefox", Exe: os.Args[0], Out: t.TempDir(), Profiles: 1, Tabs: 3, Wait: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if n != 9 {
		t.Errorf("%d hellos, want 9 (three connections to each of three addresses)", n)
	}
}
