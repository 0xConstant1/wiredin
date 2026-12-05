package tls

import (
	stdtls "crypto/tls"
	"testing"
)

const (
	testX448      stdtls.CurveID = 0x001e
	testFFDHE2048 stdtls.CurveID = 0x0100
	testFFDHE3072 stdtls.CurveID = 0x0101
	testFFDHE4096 stdtls.CurveID = 0x0102
)

func TestGroupsInterop(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	for _, c := range []struct {
		name   string
		group  stdtls.CurveID
		shares []stdtls.CurveID
		args   []string
		hrr    bool
	}{
		{"X448", testX448, []stdtls.CurveID{testX448}, []string{"-tls1_3", "-groups", "X448"}, false},
		{"ffdhe2048", testFFDHE2048, []stdtls.CurveID{testFFDHE2048}, []string{"-tls1_3", "-groups", "ffdhe2048"}, false},
		{"ffdhe4096", testFFDHE4096, []stdtls.CurveID{testFFDHE4096}, []string{"-tls1_3", "-groups", "ffdhe4096"}, false},
		{"ffdhe3072 HRR", testFFDHE3072, []stdtls.CurveID{stdtls.X25519}, []string{"-tls1_3", "-groups", "ffdhe3072"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			addr := opensslServer(t, cert, key, c.args...)
			spec := sharesSpec([]stdtls.CurveID{stdtls.X25519, c.group}, c.shares)
			conn, err := dialOpenSSL(t, addr, spec)
			if err != nil {
				t.Fatal(err)
			}
			st := conn.ConnectionState()
			if st.CurveID != CurveID(c.group) || st.HelloRetryRequest != c.hrr {
				t.Fatalf("group %v, HRR %v", st.CurveID, st.HelloRetryRequest)
			}
		})
	}
	t.Run("TLS 1.2 X448", func(t *testing.T) {
		addr := opensslServer(t, cert, key, "-tls1_2", "-groups", "X448")
		conn, err := dialOpenSSL(t, addr, withCurves(handshakeSpec(nil, VersionTLS12), stdtls.X25519, testX448))
		if err != nil {
			t.Fatal(err)
		}
		if g := conn.ConnectionState().CurveID; g != CurveID(testX448) {
			t.Fatalf("group %v", g)
		}
	})
}

func TestGroupsNotOffered(t *testing.T) {
	cert, key := opensslCert(t, "-newkey", "rsa:2048")
	addr := opensslServer(t, cert, key, "-groups", "X448")
	if _, err := dialOpenSSL(t, addr, handshakeSpec(nil, VersionTLS13)); err == nil {
		t.Fatal("completed without offering X448")
	}
}
