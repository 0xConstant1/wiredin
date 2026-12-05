package tls

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os/exec"
	"testing"
	"time"
)

// fakeTLS12Server answers one ClientHello with suite and the ServerKeyExchange
// skx returns, or half-closes after the ClientHello when skx is nil. It
// returns the description of the first alert the client sends, or -1.
func fakeTLS12Server(t *testing.T, key *rsa.PrivateKey, suite uint16,
	skx func(hello *clientHelloMsg, sh *serverHelloMsg) *serverKeyExchangeMsg) (string, <-chan int) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "peer.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	alerts := make(chan int, 1)
	go func() {
		desc := -1
		defer func() { alerts <- desc }()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		rec, err := readRecord(c)
		if err != nil {
			return
		}
		hello := new(clientHelloMsg)
		if !hello.unmarshal(rec[5:]) {
			return
		}
		if skx == nil {
			c.(*net.TCPConn).CloseWrite()
		} else {
			sh := &serverHelloMsg{vers: VersionTLS12, random: make([]byte, 32), cipherSuite: suite,
				secureRenegotiationSupported: true}
			rand.Read(sh.random)
			var flight []byte
			for _, m := range []handshakeMessage{sh, &certificateMsg{certificates: [][]byte{der}}, skx(hello, sh), &serverHelloDoneMsg{}} {
				b, err := m.marshal()
				if err != nil {
					return
				}
				flight = append(flight, b...)
			}
			c.Write(append([]byte{22, 3, 3, byte(len(flight) >> 8), byte(len(flight))}, flight...))
		}
		for {
			rec, err := readRecord(c)
			if err != nil {
				return
			}
			if rec[0] == 21 && len(rec) == 7 {
				desc = int(rec[6])
				return
			}
		}
	}()
	return ln.Addr().String(), alerts
}

// TestOpenSSLAlertsMatchStack measures s_client's alerts; OpenSSL3 follows it.
func TestOpenSSLAlertsMatchStack(t *testing.T) {
	bin := opensslBin(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	odd := func(bits int) []byte {
		p := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		return p.Add(p, big.NewInt(1)).Bytes()
	}
	dhe := func(bits int) func(*clientHelloMsg, *serverHelloMsg) *serverKeyExchangeMsg {
		return func(hello *clientHelloMsg, sh *serverHelloMsg) *serverKeyExchangeMsg {
			return signedDHESKX(t, key, hello, sh, dheParams(odd(bits), []byte{2}, []byte{3}))
		}
	}
	for _, tc := range []struct {
		name   string
		kind   FailureKind
		suite  uint16
		cipher string
		skx    func(*clientHelloMsg, *serverHelloMsg) *serverKeyExchangeMsg
	}{
		{"EOF", FailureHandshakeEOF, 0, "", nil},
		{"bad signature", FailureKeyExchangeSignature, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "",
			func(hello *clientHelloMsg, sh *serverHelloMsg) *serverKeyExchangeMsg {
				skx := ecdheSKX(t, key, hello, sh)
				skx.key[len(skx.key)-1] ^= 1
				return skx
			}},
		{"DHE 512", FailureDHEPrimeTooSmall, 0x009e, "DHE-RSA-AES128-GCM-SHA256", dhe(512)},
		{"DHE 10008", FailureDHEPrimeTooLarge, 0x009e, "DHE-RSA-AES128-GCM-SHA256", dhe(10008)},
		{"unoffered suite", FailureUnofferedSuite, 0x009e, "ECDHE-RSA-AES128-GCM-SHA256", dhe(2048)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, alerts := fakeTLS12Server(t, key, tc.suite, tc.skx)
			args := []string{"s_client", "-connect", addr, "-tls1_2"}
			if tc.cipher != "" {
				args = append(args, "-cipher", tc.cipher)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, args...)
			cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			got := <-alerts
			cmd.Process.Kill()
			cmd.Wait()
			if want := int(OpenSSL3().Alerts[tc.kind]); got != want {
				t.Errorf("s_client sent alert %d, OpenSSL3 maps %d", got, want)
			}
		})
	}
}

func TestUnofferedSuiteAlert(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		stack Stack
		want  int
	}{{"Go", Stack{}, int(alertHandshakeFailure)}, {"OpenSSL3", OpenSSL3(), 47}, {"SunJSSE25", SunJSSE25(), 47}} {
		addr, alerts := fakeTLS12Server(t, key, 0x009e, func(hello *clientHelloMsg, sh *serverHelloMsg) *serverKeyExchangeMsg {
			return ecdheSKX(t, key, hello, sh)
		})
		nc, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		spec := handshakeSpec(t, VersionTLS12)
		c := UClientWithStack(nc, &Config{ServerName: "peer.test", InsecureSkipVerify: true}, spec, tc.stack)
		if err := c.Handshake(); err == nil {
			t.Fatalf("%s: handshake succeeded", tc.name)
		}
		nc.Close()
		if got := <-alerts; got != tc.want {
			t.Errorf("%s: alert %d, want %d", tc.name, got, tc.want)
		}
	}
}
