package wiredin_test

import (
	"bufio"
	"crypto/tls"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wiredin "github.com/0xConstant1/wiredin"
)

// opensslPeer runs `openssl s_server -rev` with a fresh RSA certificate.
func opensslPeer(t *testing.T, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not on PATH")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if out, err := exec.Command(bin, "req", "-x509", "-nodes", "-days", "1", "-subj", "/CN=peer.test",
		"-newkey", "rsa:2048", "-keyout", key, "-out", cert).CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, append([]string{"s_server", "-rev", "-accept", "127.0.0.1:0", "-cert", cert, "-key", key}, args...)...)
	stdin, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Process.Kill(); cmd.Wait() })
	addr := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if a, ok := strings.CutPrefix(sc.Text(), "ACCEPT "); ok {
				addr <- a
				break
			}
		}
		for sc.Scan() {
		}
	}()
	select {
	case a := <-addr:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("s_server did not start")
		return ""
	}
}

func TestLegacySuites(t *testing.T) {
	for _, c := range []struct {
		cipher string
		id     uint16
	}{
		{"DHE-RSA-AES128-GCM-SHA256", wiredin.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		{"DHE-RSA-AES256-GCM-SHA384", wiredin.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384},
		{"DHE-RSA-CHACHA20-POLY1305", wiredin.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		{"DHE-RSA-AES128-SHA256", wiredin.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256},
		{"DHE-RSA-AES256-SHA256", wiredin.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256},
		{"DHE-RSA-AES128-SHA", wiredin.TLS_DHE_RSA_WITH_AES_128_CBC_SHA},
		{"DHE-RSA-AES256-SHA", wiredin.TLS_DHE_RSA_WITH_AES_256_CBC_SHA},
		{"AES256-SHA256", wiredin.TLS_RSA_WITH_AES_256_CBC_SHA256},
		{"ECDHE-RSA-AES256-SHA384", wiredin.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384},
	} {
		t.Run(c.cipher, func(t *testing.T) {
			addr := opensslPeer(t, "-tls1_2", "-cipher", c.cipher)
			p := wiredin.Profile{Name: "legacy", Spec: func() *wiredin.ClientHelloSpec {
				return &wiredin.ClientHelloSpec{
					CipherSuites: []uint16{c.id},
					Extensions: []wiredin.Extension{
						&wiredin.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519}},
						&wiredin.SupportedPointsExtension{Formats: []uint8{0}},
						&wiredin.SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{tls.PKCS1WithSHA256}},
					},
				}
			}}
			conn, err := wiredin.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}, p)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if s := conn.ConnectionState().CipherSuite; s != c.id {
				t.Fatalf("suite %#04x", s)
			}
		})
	}
	if wiredin.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 != 0xc024 {
		t.Fatal("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384")
	}
}
