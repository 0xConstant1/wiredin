package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// CaptureOptions says which browser to run and how.
type CaptureOptions struct {
	Browser, Exe, Out string
	Host              string
	Tabs              int
	Profiles          int
	Wait, Warmup      time.Duration
}

var versionRE = regexp.MustCompile(`\d+(\.\d+)+`)

// Capture runs the browser headless with fresh profiles against a local
// listener and writes every ClientHello it sends, and its version, to Out.
// Chrome first runs once per profile to fetch its experiment seed; that
// launch's hellos are dropped. Safari, which has neither a headless mode nor
// profiles, is opened in the background and quit after each launch; its Exe
// is the app bundle. Safari's TLS comes with the operating system, so its
// captures are versioned by the macOS version, which Safari's version
// matches when it ships with that macOS (Safari 26 with macOS and iOS 26);
// detail.txt records both.
func Capture(o CaptureOptions) (int, error) {
	args, ok := browserArgs[o.Browser]
	if !ok && o.Browser != "safari" || o.Exe == "" || o.Out == "" || o.Profiles < 1 {
		return 0, errors.New("capture needs -browser chrome|edge|firefox|safari, -exe, -out and -profiles")
	}
	if o.Host == "" {
		o.Host = "localhost"
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return 0, err
	}
	vc := exec.Command(o.Exe, "--version")
	if o.Browser == "safari" {
		vc = exec.Command("sw_vers", "-productVersion")
	}
	full, err := versionOf(vc)
	if err != nil {
		return 0, err
	}
	if o.Browser == "safari" {
		sv, err := versionOf(exec.Command("defaults", "read", filepath.Join(o.Exe, "Contents", "Info"), "CFBundleShortVersionString"))
		if err != nil {
			return 0, err
		}
		detail := fmt.Sprintf("Safari %s on macOS %s\n", sv, full)
		if err := os.WriteFile(filepath.Join(o.Out, "detail.txt"), []byte(detail), 0o644); err != nil {
			return 0, err
		}
	}
	if err := os.WriteFile(filepath.Join(o.Out, "version.txt"), []byte(full+"\n"), 0o644); err != nil {
		return 0, err
	}
	cert, err := selfSigned()
	if err != nil {
		return 0, err
	}
	if o.Tabs < 1 {
		o.Tabs = 1
	}
	var phase atomic.Value
	phase.Store("")
	var n, inPhase atomic.Int32
	var last atomic.Int64
	var wg sync.WaitGroup
	var urls []string
	var lns []net.Listener
	defer func() {
		for _, ln := range lns {
			ln.Close()
		}
	}()
	for range o.Tabs {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		lns = append(lns, ln)
		urls = append(urls, fmt.Sprintf("https://%s:%d/", o.Host, ln.Addr().(*net.TCPAddr).Port))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer c.Close()
					raw, err := readHello(c)
					if err != nil {
						return
					}
					if p := phase.Load().(string); p != "" {
						name := fmt.Sprintf("%s-%03d.hex", p, n.Add(1))
						os.WriteFile(filepath.Join(o.Out, name), []byte(hex.EncodeToString(raw)+"\n"), 0o644)
						inPhase.Add(1)
						last.Store(time.Now().UnixNano())
					}
					answer(c, raw, cert)
				}()
			}
		}()
	}
	// A launch ends once its hellos have stopped for helloIdle.
	quiet := func() bool {
		return inPhase.Load() > 0 && time.Since(time.Unix(0, last.Load())) > helloIdle
	}
	for i := 1; i <= o.Profiles; i++ {
		dir, err := os.MkdirTemp("", "wiredin-fresh-")
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(dir)
		if (o.Browser == "chrome" || o.Browser == "edge") && o.Warmup > 0 {
			seed := filepath.Join(dir, "VariationsSeedV2")
			launch(o.Exe, args(dir, urls), o.Warmup, func() bool {
				_, err := os.Stat(seed)
				return err == nil
			})
			if _, err := os.Stat(seed); o.Browser == "chrome" && err != nil {
				return 0, errors.New("Chrome did not fetch its experiment seed during the warm-up launch")
			}
		}
		inPhase.Store(0)
		phase.Store(fmt.Sprintf("p%d", i))
		if o.Browser == "safari" {
			launchSafari(o.Exe, urls, o.Wait, quiet)
		} else {
			launch(o.Exe, args(dir, urls), o.Wait, quiet)
		}
		time.Sleep(time.Second)
		phase.Store("")
	}
	for _, ln := range lns {
		ln.Close()
	}
	wg.Wait()
	if int(n.Load()) < o.Profiles {
		return int(n.Load()), fmt.Errorf("only %d hellos from %d profiles", n.Load(), o.Profiles)
	}
	return int(n.Load()), nil
}

// helloIdle is how long a launch waits after its last hello before it ends.
const helloIdle = 3 * time.Second

var browserArgs = map[string]func(profile string, urls []string) []string{
	"chrome": chromiumArgs,
	"edge":   chromiumArgs,
	"firefox": func(profile string, urls []string) []string {
		return append([]string{"--headless", "--no-remote", "--profile", profile}, urls...)
	},
}

func chromiumArgs(profile string, urls []string) []string {
	return append([]string{"--headless=new", "--no-sandbox", "--no-first-run", "--no-default-browser-check", "--user-data-dir=" + profile}, urls...)
}

// launch runs the browser until done reports true or d passes, then stops
// it and every process it started.
func launch(exe string, args []string, d time.Duration, done func() bool) {
	cmd := exec.Command(exe, args...)
	setGroup(cmd)
	if err := cmd.Start(); err != nil {
		return
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	if waitFor(exited, d, done) {
		return
	}
	stopGroup(cmd, false)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		stopGroup(cmd, true)
		<-exited
	}
}

// waitFor waits until exited closes (true), or done reports true or d
// passes (false).
func waitFor(exited <-chan struct{}, d time.Duration, done func() bool) bool {
	deadline := time.After(d)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-exited:
			return true
		case <-deadline:
			return false
		case <-tick.C:
			if done() {
				return false
			}
		}
	}
}

func versionOf(cmd *exec.Cmd) (string, error) {
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w", cmd, err)
	}
	v := versionRE.FindString(string(out))
	if v == "" {
		return "", fmt.Errorf("no version in %q", out)
	}
	return v, nil
}

// launchSafari opens the urls in Safari until done reports true or d
// passes, then quits it, which also ends the networking process that holds
// its connections.
func launchSafari(app string, urls []string, d time.Duration, done func() bool) {
	if exec.Command("open", append([]string{"-g", "-a", app}, urls...)...).Run() != nil {
		return
	}
	waitFor(nil, d, done)
	exec.Command("osascript", "-e", `quit app "Safari"`).Run()
	time.Sleep(2 * time.Second)
	exec.Command("pkill", "-x", "Safari").Run()
}

// readHello reads TLS records until they hold a whole handshake message.
func readHello(c net.Conn) ([]byte, error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var raw, msg []byte
	for len(msg) < 4 || len(msg) < 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return nil, err
		}
		if hdr[0] != 0x16 {
			return nil, errors.New("not a handshake record")
		}
		frag := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		if _, err := io.ReadFull(c, frag); err != nil {
			return nil, err
		}
		raw = append(append(raw, hdr...), frag...)
		msg = append(msg, frag...)
	}
	return raw, nil
}

// answer completes the handshake with a certificate the browser does not
// trust, so that it sees a certificate error, as on a real site, rather
// than a dropped connection, which Firefox retries with a reduced hello.
func answer(c net.Conn, hello []byte, cert tls.Certificate) {
	tc := tls.Server(&replayConn{c, io.MultiReader(bytes.NewReader(hello), c)}, &tls.Config{Certificates: []tls.Certificate{cert}})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	tc.Handshake()
}

type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
