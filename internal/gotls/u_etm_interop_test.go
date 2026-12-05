package tls

import "testing"

func etmSpec(version uint16, suite uint16) *ClientHelloSpec {
	s := handshakeSpec(nil, VersionTLS12)
	s.CipherSuites = []uint16{suite}
	for i, e := range s.Extensions {
		if _, ok := e.(*SupportedVersionsExtension); ok {
			s.Extensions[i] = &SupportedVersionsExtension{Versions: []uint16{version}}
		}
	}
	s.Extensions = append(s.Extensions, &EncryptThenMACExtension{})
	return s
}

func TestETMInterop(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	for _, v := range []struct {
		name    string
		flag    string
		version uint16
	}{
		{"TLS 1.0", "-tls1", VersionTLS10},
		{"TLS 1.1", "-tls1_1", VersionTLS11},
		{"TLS 1.2", "-tls1_2", VersionTLS12},
	} {
		for _, c := range []struct {
			cipher string
			id     uint16
		}{
			{"AES128-SHA", TLS_RSA_WITH_AES_128_CBC_SHA},
			{"ECDHE-RSA-AES128-SHA", TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		} {
			for _, noETM := range []bool{false, true} {
				name := v.name + " " + c.cipher
				args := []string{v.flag, "-cipher", c.cipher + "@SECLEVEL=0"}
				if noETM {
					name += " no_etm"
					args = append(args, "-no_etm")
				}
				t.Run(name, func(t *testing.T) {
					addr := opensslServer(t, cert, key, args...)
					conn, err := dialOpenSSL(t, addr, etmSpec(v.version, c.id))
					if err != nil {
						t.Fatal(err)
					}
					if conn.ConnectionState().Version != v.version {
						t.Fatalf("version %x", conn.ConnectionState().Version)
					}
					if conn.in.etm != !noETM || conn.out.etm != !noETM {
						t.Fatalf("etm in %v out %v", conn.in.etm, conn.out.etm)
					}
				})
			}
		}
	}
}

func TestETMNotForAEAD(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	addr := opensslServer(t, cert, key, "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256")
	conn, err := dialOpenSSL(t, addr, etmSpec(VersionTLS12, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256))
	if err != nil {
		t.Fatal(err)
	}
	if conn.in.etm || conn.out.etm {
		t.Fatal("encrypt_then_mac with an AEAD suite")
	}
}
