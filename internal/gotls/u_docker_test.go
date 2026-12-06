package tls

import (
	"bufio"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dockerServer is OpenSSL's s_server in a Linux container, where it takes
// stdin commands (R renegotiates, c requests a client certificate); Windows
// builds of s_server cannot read commands from a pipe.
type dockerServer struct {
	addr  string
	log   *syncLog
	stdin io.WriteCloser
}

func (s *dockerServer) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(s.stdin, line+"\n"); err != nil {
		t.Fatal(err)
	}
}

func dockerOpenSSLServer(t *testing.T, args ...string) *dockerServer {
	t.Helper()
	image := os.Getenv("WIREDIN_OPENSSL_IMAGE")
	if image == "" {
		image = "review-openssl:3.5"
	}
	if exec.Command("docker", "image", "inspect", image).Run() != nil {
		t.Skipf("docker image %s not available", image)
	}
	port := freePort(t)
	name := "wiredin-test-" + strconv.Itoa(port)
	script := "openssl req -x509 -nodes -days 1 -subj /CN=peer.test -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem 2>/dev/null && " +
		"exec openssl s_server -accept 4433 -cert /tmp/c.pem -key /tmp/k.pem -msg " + strings.Join(args, " ")
	cmd := exec.Command("docker", "run", "--rm", "-i", "--name", name,
		"-p", "127.0.0.1:"+strconv.Itoa(port)+":4433", "--entrypoint", "sh", image, "-c", script)
	cmd.Env = append(os.Environ(), "MSYS_NO_PATHCONV=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	log := new(syncLog)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		exec.Command("docker", "rm", "-f", name).Run()
		cmd.Wait()
		if t.Failed() {
			t.Logf("s_server output:\n%s", log.String())
		}
	})
	for deadline := time.Now().Add(60 * time.Second); !strings.Contains(log.String(), "ACCEPT"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("s_server did not start:\n%s", log.String())
		}
	}
	return &dockerServer{addr: "127.0.0.1:" + strconv.Itoa(port), log: log, stdin: stdin}
}

// dialDocker handshakes a client of spec and stack with s.
func dialDocker(t *testing.T, s *dockerServer, spec *ClientHelloSpec, stack Stack, config *Config) (*Conn, *bufio.Reader) {
	t.Helper()
	nc, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	min, max := spec.versions()
	if config == nil {
		config = &Config{}
	}
	config.ServerName, config.InsecureSkipVerify, config.MinVersion, config.MaxVersion = "peer.test", true, min, max
	c := UClientWithStack(nc, config, spec, stack)
	c.SetDeadline(time.Now().Add(30 * time.Second))
	t.Cleanup(func() { c.Close() })
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return c, bufio.NewReader(c)
}

// exchange has s send a line to c and c send token back.
func exchange(t *testing.T, s *dockerServer, c *Conn, r *bufio.Reader, token string) error {
	t.Helper()
	s.send(t, "from-server")
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if line != "from-server\n" {
		t.Fatalf("read %q", line)
	}
	if _, err := io.WriteString(c, token+"\n"); err != nil {
		return err
	}
	if !s.log.waitFor(token) {
		t.Fatalf("s_server never got %q", token)
	}
	return nil
}

// dockerGnuTLSServer is gnutls-serv in echo mode.
func dockerGnuTLSServer(t *testing.T, args ...string) *dockerServer {
	t.Helper()
	const image = "review-gnutls"
	if exec.Command("docker", "image", "inspect", image).Run() != nil {
		t.Skipf("docker image %s not available", image)
	}
	port := freePort(t)
	name := "wiredin-test-" + strconv.Itoa(port)
	script := "openssl req -x509 -nodes -days 1 -subj /CN=peer.test -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem 2>/dev/null && " +
		"exec gnutls-serv --echo -p 4433 --x509certfile /tmp/c.pem --x509keyfile /tmp/k.pem " + strings.Join(args, " ")
	cmd := exec.Command("docker", "run", "--rm", "--name", name,
		"-p", "127.0.0.1:"+strconv.Itoa(port)+":4433", "--entrypoint", "sh", image, "-c", script)
	cmd.Env = append(os.Environ(), "MSYS_NO_PATHCONV=1")
	log := new(syncLog)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("docker", "rm", "-f", name).Run()
		cmd.Wait()
		if t.Failed() {
			t.Logf("gnutls-serv output:\n%s", log.String())
		}
	})
	for deadline := time.Now().Add(60 * time.Second); !strings.Contains(log.String(), "listening"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("gnutls-serv did not start:\n%s", log.String())
		}
	}
	time.Sleep(200 * time.Millisecond)
	return &dockerServer{addr: "127.0.0.1:" + strconv.Itoa(port), log: log}
}
