package tls

import (
	"bufio"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func opensslBin(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not on PATH")
	}
	return bin
}

// opensslCert makes a self-signed certificate for peer.test; keyArgs are `openssl req` key options.
func opensslCert(t *testing.T, keyArgs ...string) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	args := append([]string{"req", "-x509", "-nodes", "-days", "1", "-subj", "/CN=peer.test",
		"-addext", "subjectAltName=DNS:peer.test", "-keyout", keyFile, "-out", certFile}, keyArgs...)
	if out, err := exec.Command(opensslBin(t), args...).CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v\n%s", err, out)
	}
	return certFile, keyFile
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// opensslServer runs `openssl s_server -rev` until the test ends and returns its address.
func opensslServer(t *testing.T, certFile, keyFile string, args ...string) string {
	t.Helper()
	addr, _ := opensslServerLog(t, certFile, keyFile, args...)
	return addr
}

type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// waitFor reports whether s shows up in the log within a few seconds.
func (l *syncLog) waitFor(s string) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(l.String(), s) {
			return true
		}
	}
	return false
}

// opensslServerLog is opensslServer that also returns s_server's stderr.
func opensslServerLog(t *testing.T, certFile, keyFile string, args ...string) (string, *syncLog) {
	t.Helper()
	port := freePort(t)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	cmd := exec.Command(opensslBin(t), append([]string{"s_server", "-rev", "-accept", addr,
		"-cert", certFile, "-key", keyFile}, args...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	log := new(syncLog)
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("s_server stderr:\n%s", log.String())
		}
	})
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "ACCEPT") {
				close(ready)
				break
			}
		}
		io.Copy(io.Discard, out)
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatalf("s_server did not start: %s", log.String())
	}
	return addr, log
}

// dialOpenSSL handshakes a UClient with spec and checks the -rev echo.
func dialOpenSSL(t *testing.T, addr string, spec *ClientHelloSpec) (*Conn, error) {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	min, max := spec.versions()
	c := UClient(nc, &Config{ServerName: "peer.test", InsecureSkipVerify: true, MinVersion: min, MaxVersion: max}, spec)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	if err := c.Handshake(); err != nil {
		return nil, err
	}
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return nil, err
	}
	if line != "gnip\n" {
		t.Fatalf("echo = %q", line)
	}
	return c, nil
}

func TestOpenSSLHarness(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	addr := opensslServer(t, cert, key)
	c, err := dialOpenSSL(t, addr, handshakeSpec(nil, VersionTLS13))
	if err != nil {
		t.Fatal(err)
	}
	if v := c.ConnectionState().Version; v != VersionTLS13 {
		t.Fatalf("version %x", v)
	}
}
