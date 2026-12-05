package tls

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// readRecord reads one TLS record from r.
func readRecord(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// eofAfterHello handshakes a client of stack against a server that reads the
// ClientHello and half-closes, and returns what the client sent afterwards.
func eofAfterHello(t *testing.T, stack Stack) []byte {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer s.Close()
		s.SetDeadline(time.Now().Add(10 * time.Second))
		readRecord(s)
		s.(*net.TCPConn).CloseWrite()
		rest, _ := io.ReadAll(s)
		got <- rest
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := UClientWithStack(nc, &Config{ServerName: "example.com", InsecureSkipVerify: true}, handshakeSpec(t, VersionTLS13), stack)
	if err := c.Handshake(); err == nil {
		t.Fatal("handshake succeeded")
	}
	c.Close()
	return <-got
}

func TestEOFAlert(t *testing.T) {
	// The record version is Go's; only the description was measured.
	if got := eofAfterHello(t, OpenSSL3()); len(got) != 7 || got[0] != 21 || !slices.Equal(got[3:], []byte{0, 2, 2, 50}) {
		t.Errorf("OpenSSL3 sent %x, want one fatal decode_error alert", got)
	}
	if got := eofAfterHello(t, Stack{}); len(got) != 0 {
		t.Errorf("Go sent %x after EOF, want nothing", got)
	}
}

func ecdheSKX(t *testing.T, key *rsa.PrivateKey, hello *clientHelloMsg, sh *serverHelloMsg) *serverKeyExchangeMsg {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var p cryptobyte.Builder
	p.AddUint8(3)
	p.AddUint16(uint16(X25519))
	p.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(priv.PublicKey().Bytes()) })
	params := p.BytesOrPanic()
	digest := sha256.Sum256(slices.Concat(hello.random, sh.random, params))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddBytes(params)
	b.AddUint16(uint16(PKCS1WithSHA256))
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })
	return &serverKeyExchangeMsg{key: b.BytesOrPanic()}
}

func TestKeyExchangeSignatureAlert(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	hello := &clientHelloMsg{random: make([]byte, 32), supportedCurves: []CurveID{X25519},
		supportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256}}
	sh := &serverHelloMsg{random: make([]byte, 32)}
	flip := func(skx *serverKeyExchangeMsg) *serverKeyExchangeMsg {
		skx.key[len(skx.key)-1] ^= 1
		return skx
	}
	for _, tc := range []struct {
		name string
		ka   keyAgreement
		skx  *serverKeyExchangeMsg
	}{
		{"ECDHE", &ecdheKeyAgreement{version: VersionTLS12, isRSA: true}, flip(ecdheSKX(t, key, hello, sh))},
		{"DHE", dheRSAKA(VersionTLS12), flip(signedDHESKX(t, key, hello, sh, dheParams(rfc3526Group14().Bytes(), []byte{2}, []byte{3})))},
	} {
		err := tc.ka.processServerKeyExchange(&Config{}, hello, sh, cert, tc.skx)
		if err == nil {
			t.Fatalf("%s: accepted a bad signature", tc.name)
		}
		if got := (&Conn{u: &uState{stack: OpenSSL3()}}).uKeyExchangeAlert(err, alertIllegalParameter); got != alertDecryptError {
			t.Errorf("%s: OpenSSL3 alert %v (%v)", tc.name, got, err)
		}
		if got := (&Conn{}).uKeyExchangeAlert(err, alertIllegalParameter); got != alertIllegalParameter {
			t.Errorf("%s: Go alert %v", tc.name, got)
		}
	}
}
