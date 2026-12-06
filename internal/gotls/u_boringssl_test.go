package tls

import (
	"bufio"
	"bytes"
	"crypto"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dockerBoringSSLServer runs bsslserve with the files in dir at /certs.
func dockerBoringSSLServer(t *testing.T, dir string, args ...string) *dockerServer {
	t.Helper()
	const image = "review-boringssl"
	if exec.Command("docker", "image", "inspect", image).Run() != nil {
		t.Skipf("docker image %s not available", image)
	}
	port := freePort(t)
	name := "wiredin-test-" + strconv.Itoa(port)
	cmd := exec.Command("docker", append([]string{"run", "--rm", "--name", name, "-v", dir + ":/certs",
		"-p", "127.0.0.1:" + strconv.Itoa(port) + ":4433", image,
		"-cert", "/certs/leaf.der", "-key", "/certs/leaf.key"}, args...)...)
	log := new(syncLog)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("docker", "rm", "-f", name).Run()
		cmd.Wait()
		if t.Failed() {
			t.Logf("bsslserve output:\n%s", log.String())
		}
	})
	for deadline := time.Now().Add(60 * time.Second); !strings.Contains(log.String(), "ACCEPT"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("bsslserve did not start:\n%s", log.String())
		}
	}
	time.Sleep(200 * time.Millisecond)
	return &dockerServer{addr: "127.0.0.1:" + strconv.Itoa(port), log: log}
}

func writeKey(t *testing.T, path string, key crypto.Signer) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// bsslCerts writes a leaf and its key to a new directory for bsslserve.
func bsslCerts(t *testing.T) (dir string, leaf *x509.Certificate, key crypto.Signer) {
	t.Helper()
	dir = t.TempDir()
	leaf, key = makeDCLeaf(t, true)
	if err := os.WriteFile(filepath.Join(dir, "leaf.der"), leaf.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	writeKey(t, filepath.Join(dir, "leaf.key"), key)
	return dir, leaf, key
}

func bsslDial(s *dockerServer, spec *ClientHelloSpec, stack Stack) (*Conn, error) {
	return dockerDial(s, spec, stack, nil)
}

// dockerDial handshakes with s, after setup if it is not nil.
func dockerDial(s *dockerServer, spec *ClientHelloSpec, stack Stack, setup func(*Conn)) (*Conn, error) {
	nc, err := net.Dial("tcp", s.addr)
	if err != nil {
		return nil, err
	}
	min, max := spec.versions()
	c := UClientWithStack(nc, &Config{ServerName: "peer.test", InsecureSkipVerify: true, MinVersion: min, MaxVersion: max}, spec, stack)
	if setup != nil {
		setup(c)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := c.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func bsslEcho(t *testing.T, c *Conn) {
	t.Helper()
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if l, err := bufio.NewReader(c).ReadString('\n'); err != nil || l != "ping\n" {
		t.Fatalf("echo %q, %v", l, err)
	}
}

func chromeCaptureSpec(t *testing.T) *ClientHelloSpec {
	t.Helper()
	b, err := os.ReadFile("../../testdata/browsers/chrome158.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBoringSSLDelegatedCredential(t *testing.T) {
	for _, tc := range []struct {
		name  string
		valid time.Duration
	}{{"valid", time.Hour}, {"expired", -time.Minute}} {
		dir, leaf, leafKey := bsslCerts(t)
		key := dcKey(t)
		dc := makeDelegatedCredential(leaf, leafKey, key, PSSWithSHA256, ECDSAWithP256AndSHA256, tc.valid)
		if err := os.WriteFile(filepath.Join(dir, "dc.der"), dc, 0o644); err != nil {
			t.Fatal(err)
		}
		writeKey(t, filepath.Join(dir, "dc.key"), key)
		s := dockerBoringSSLServer(t, dir, "-dc", "/certs/dc.der", "-dc-key", "/certs/dc.key")
		spec := handshakeSpec(t, VersionTLS13)
		spec.Extensions = append([]Extension{&DelegatedCredentialsExtension{Schemes: []stdtls.SignatureScheme{stdtls.ECDSAWithP256AndSHA256}}}, spec.Extensions...)
		c, err := bsslDial(s, spec, Stack{})
		if tc.valid > 0 {
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			bsslEcho(t, c)
			c.Close()
			if !s.log.waitFor("delegated credential 1") {
				t.Errorf("%s: the server did not use its delegated credential", tc.name)
			}
			continue
		}
		if err == nil {
			c.Close()
			t.Fatalf("%s: handshake accepted an expired delegated credential", tc.name)
		}
		if !s.log.waitFor("alert 47") {
			t.Errorf("%s: %v; the server got no illegal_parameter", tc.name, err)
		}
	}
}

func TestBoringSSLALPS(t *testing.T) {
	settings := []byte{0, 3, 0, 0, 0x10, 0}
	for _, cp := range []uint16{uExtensionALPSOld, uExtensionALPS} {
		dir, _, _ := bsslCerts(t)
		args := []string{"-alps", "h2=" + hex.EncodeToString(settings)}
		if cp == uExtensionALPS {
			args = append(args, "-alps-new")
		}
		s := dockerBoringSSLServer(t, dir, args...)
		spec := handshakeSpec(t, VersionTLS13)
		spec.Extensions = append([]Extension{&ApplicationSettingsExtension{CodePoint: cp, Protocols: []string{"h2"}, Settings: map[string][]byte{"h2": {1, 2}}}}, spec.Extensions...)
		c, err := bsslDial(s, spec, Stack{})
		if err != nil {
			t.Fatalf("code point %d: %v", cp, err)
		}
		if got := c.PeerApplicationSettings(); !bytes.Equal(got, settings) {
			t.Errorf("code point %d: server settings %x", cp, got)
		}
		bsslEcho(t, c)
		c.Close()
		if cp == uExtensionALPS {
			c, err := bsslDial(s, chromeCaptureSpec(t), BoringSSL())
			if err != nil {
				t.Fatalf("Chrome's hello: %v", err)
			}
			if got := c.PeerApplicationSettings(); !bytes.Equal(got, settings) {
				t.Errorf("Chrome's hello: server settings %x", got)
			}
			bsslEcho(t, c)
			c.Close()
		}
	}
}

func TestBoringSSLBrotli(t *testing.T) {
	dir, _, _ := bsslCerts(t)
	s := dockerBoringSSLServer(t, dir, "-brotli")
	c, err := bsslDial(s, chromeCaptureSpec(t), BoringSSL())
	if err != nil {
		t.Fatal(err)
	}
	bsslEcho(t, c)
	c.Close()
	if !s.log.waitFor("compressed") {
		t.Error("the server did not compress its certificate")
	}
}
