package tls

import (
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func suiteSpec(suite uint16) *ClientHelloSpec {
	s := handshakeSpec(nil, VersionTLS12)
	s.CipherSuites = []uint16{suite}
	return s
}

func TestSuitesInterop(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	for _, c := range []struct {
		cipher string
		id     uint16
	}{
		{"DHE-RSA-AES128-GCM-SHA256", 0x009e},
		{"DHE-RSA-AES256-GCM-SHA384", 0x009f},
		{"DHE-RSA-CHACHA20-POLY1305", 0xccaa},
		{"DHE-RSA-AES128-SHA256", 0x0067},
		{"DHE-RSA-AES256-SHA256", 0x006b},
		{"DHE-RSA-AES128-SHA", 0x0033},
		{"DHE-RSA-AES256-SHA", 0x0039},
		{"ECDHE-RSA-AES256-SHA384", 0xc028},
		{"AES256-SHA256", 0x003d},
	} {
		t.Run(c.cipher, func(t *testing.T) {
			addr := opensslServer(t, cert, key, "-tls1_2", "-cipher", c.cipher)
			conn, err := dialOpenSSL(t, addr, suiteSpec(c.id))
			if err != nil {
				t.Fatal(err)
			}
			st := conn.ConnectionState()
			if st.CipherSuite != c.id {
				t.Fatalf("suite %#04x", st.CipherSuite)
			}
		})
	}
	t.Run("ECDHE-ECDSA-AES256-SHA384", func(t *testing.T) {
		cert, key := opensslCert(t, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
		addr := opensslServer(t, cert, key, "-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-SHA384")
		conn, err := dialOpenSSL(t, addr, suiteSpec(0xc024))
		if err != nil {
			t.Fatal(err)
		}
		if s := conn.ConnectionState().CipherSuite; s != 0xc024 {
			t.Fatalf("suite %#04x", s)
		}
	})
}

func TestDHETooSmallInterop(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	dh := filepath.Join(t.TempDir(), "dh1024.pem")
	if out, err := exec.Command(opensslBin(t), "genpkey", "-genparam", "-algorithm", "DH",
		"-pkeyopt", "dh_paramgen_prime_len:1024", "-out", dh).CombinedOutput(); err != nil {
		t.Fatalf("genpkey: %v\n%s", err, out)
	}
	addr, log := opensslServerLog(t, cert, key, "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0", "-dhparam", dh)
	if _, err := dialOpenSSL(t, addr, suiteSpec(0x009e)); err == nil || !strings.Contains(err.Error(), "1024-bit DH prime") {
		t.Fatalf("1024-bit DH prime: %v", err)
	}
	if !log.waitFor("SSL alert number 40") {
		t.Fatalf("no handshake_failure alert:\n%s", log.String())
	}
}

func TestSuitesNotOffered(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	addr := opensslServer(t, cert, key, "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256")
	if _, err := dialOpenSSL(t, addr, suiteSpec(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)); err == nil {
		t.Fatal("completed without offering 0x009e")
	}
}

func TestStockClientIgnoresRegistries(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	addr := opensslServer(t, cert, key, "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256")
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c := Client(nc, &Config{ServerName: "peer.test", InsecureSkipVerify: true})
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	err = c.Handshake()
	if err == nil || err.Error() != "remote error: tls: handshake failure" {
		t.Fatalf("stock client: %v", err)
	}
}
