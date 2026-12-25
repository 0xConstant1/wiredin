package tls

import (
	"crypto/rand"
	"crypto/rsa"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestDHEZeroPublicValue(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	hello := &clientHelloMsg{random: make([]byte, 32), supportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256}}
	sh := &serverHelloMsg{random: make([]byte, 32)}
	p := new(big.Int).Lsh(big.NewInt(1), 511)
	p.Add(p, big.NewInt(1))
	c := &Conn{u: &uState{stack: OpenSSL3()}}
	ka := dheRSAKA(VersionTLS12)
	c.uKeyAgreement(ka)
	skx := signedDHESKX(t, key, hello, sh, dheParams(p.Bytes(), []byte{2}, []byte{0}))
	err = ka.processServerKeyExchange(&Config{}, hello, sh, cert, skx)
	if err == nil {
		t.Fatal("accepted Ys = 0")
	}
	if got := c.uKeyExchangeAlert(err, alertIllegalParameter); got != alertIllegalParameter {
		t.Errorf("alert %v, want illegal_parameter (%v)", got, err)
	}
}

// recordingClient is a client Conn whose writes land in the returned recorder.
func recordingClient(t *testing.T, stack Stack) (*Conn, *uRecordingConn) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	go io.Copy(io.Discard, server)
	rc := &uRecordingConn{Conn: client}
	c := UClientWithStack(rc, &Config{ServerName: "example.com"}, handshakeSpec(t, VersionTLS13), stack)
	return c, rc
}

func (c *uRecordingConn) written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.out)
}

func TestServerPicksGREASEGroup(t *testing.T) {
	c, rc := recordingClient(t, Stack{})
	hs := &clientHandshakeStateTLS13{c: c, serverHello: &serverHelloMsg{serverShare: keyShare{group: 0x2a2a, data: []byte{0}}}}
	if err := hs.establishHandshakeKeys(); err == nil {
		t.Fatal("accepted the GREASE group")
	}
	if out := rc.written(); len(out) != 7 || alert(out[6]) != alertIllegalParameter {
		t.Errorf("wrote %x, want an illegal_parameter alert", out)
	}
}

func TestNoSecondAlert(t *testing.T) {
	// A local io.ErrUnexpectedEOF, from a short Rand, is not the server closing.
	c, rc := recordingClient(t, OpenSSL3())
	c.uHandshakeFailed(io.ErrUnexpectedEOF)
	if out := rc.written(); len(out) != 0 {
		t.Errorf("a local error sent %x", out)
	}
	c.in.err = io.EOF
	c.uHandshakeFailed(io.EOF)
	if out := rc.written(); len(out) != 7 || alert(out[6]) != alertDecodeError {
		t.Errorf("the server's EOF sent %x, want decode_error", out)
	}
}

func TestEOFAfterAlert(t *testing.T) {
	c, rc := recordingClient(t, OpenSSL3())
	c.sendAlert(alertIllegalParameter)
	c.in.err = io.EOF
	c.uHandshakeFailed(io.EOF)
	if out := rc.written(); len(out) != 7 {
		t.Errorf("wrote %x after the first alert", out)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestRenegotiationRandError(t *testing.T) {
	_, _, _, err := uRenegotiationOffer(RenegSunJSSE, nil, failingReader{})
	if err == nil || !strings.Contains(err.Error(), "tls: short read from Rand") {
		t.Errorf("err = %v", err)
	}
}

func TestNoGoKeyShare(t *testing.T) {
	made := 0
	uTestGoKeyShares = func() { made++ }
	defer func() { uTestGoKeyShares = nil }()
	c := UClient(nil, &Config{ServerName: "example.com"}, handshakeSpec(t, VersionTLS13))
	if _, _, _, err := c.makeClientHello(); err != nil {
		t.Fatal(err)
	}
	if made != 0 {
		t.Errorf("a spec's hello made Go's own key share %d times", made)
	}
	if _, _, _, err := Client(nil, &Config{ServerName: "example.com"}).makeClientHello(); err != nil || made != 1 {
		t.Errorf("Go's hello: %v, %d key shares", err, made)
	}
}

func TestRenegHelloDropsBrainpool13(t *testing.T) {
	s := handshakeSpec(t, VersionTLS13)
	for _, e := range s.Extensions {
		if c, ok := e.(*SupportedCurvesExtension); ok {
			c.Curves = []stdtls.CurveID{stdtls.X25519, 0x1f, 0x20, 0x21, stdtls.CurveP256}
		}
	}
	for _, e := range uRenegotiationSpec(s, RenegOpenSSL).Extensions {
		if c, ok := e.(*SupportedCurvesExtension); ok && !slices.Equal(c.Curves, []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}) {
			t.Errorf("renegotiation groups %v", c.Curves)
		}
	}
}

func greaseExtIDs(t *testing.T, hello *clientHelloMsg) []uint16 {
	raw, err := hello.marshal()
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint16
	for _, e := range parseExts(t, raw) {
		if isGREASEValue(e.id) {
			ids = append(ids, e.id)
		}
	}
	return ids
}

func TestRenegRedrawsGREASEIDs(t *testing.T) {
	for _, stack := range []Stack{{}, OpenSSL3()} {
		c := UClientWithStack(nil, &Config{ServerName: "example.com"}, greaseSpec(), stack)
		var first []uint16
		for range 16 {
			h, _, _, err := c.makeClientHello()
			if err != nil {
				t.Fatal(err)
			}
			ids := greaseExtIDs(t, h)
			if len(ids) != 2 {
				t.Fatalf("GREASE extensions %#04x", ids)
			}
			if first == nil {
				first = ids
			} else if !slices.Equal(ids, first) {
				first = nil
				break
			}
			c.handshakes, c.vers, c.secureRenegotiation = 1, VersionTLS12, true
		}
		if first != nil {
			t.Errorf("stack %v: renegotiation hellos keep GREASE extension IDs %#04x", stack.Renegotiation, first)
		}
	}
}

func TestPHABadSignatureAlgorithms(t *testing.T) {
	req := []byte{typeCertificateRequest, 0, 0, 12, 1, 7, 0, 8, 0, 13, 0, 4, 0, 3, 8, 4}
	c, rc := phaConn(t, true, req)
	if ok, err := c.uPostHandshakeAuth(); !ok || err == nil {
		t.Fatalf("ok %v, err %v", ok, err)
	}
	if out := rc.written(); len(out) != 7 || alert(out[6]) != alertDecodeError {
		t.Errorf("wrote %x, want decode_error", out)
	}
}

func TestPHAUselessRecords(t *testing.T) {
	c, _ := phaConn(t, true, certRequest([]byte{7}, extensionSignatureAlgorithms))
	c.retryCount = maxUselessRecords
	if ok, err := c.uPostHandshakeAuth(); !ok || err == nil || !strings.Contains(err.Error(), "non-advancing") {
		t.Errorf("ok %v, err %v", ok, err)
	}
}

func TestECHInnerSuites(t *testing.T) {
	spec := echTestSpec()
	spec.CipherSuites = []uint16{GREASE, TLS_AES_128_GCM_SHA256, 0xc008, 0x009e, 0x00ff, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	_, inner := echSpecHellos(t, spec, uTestECHConfigList(t, "public.test"))
	raw, err := inner.marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range helloSuites(t, raw) {
		if id>>8 != 0x13 && !isGREASEValue(id) {
			t.Errorf("inner offers %#04x", id)
		}
	}
}

func TestGREASESharedSpecConcurrent(t *testing.T) {
	spec := greaseSpec()
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			c := UClient(nil, &Config{ServerName: "example.com"}, spec)
			if _, _, _, err := c.makeClientHello(); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if !errors.Is(spec.Validate(), nil) || !uSpecHasGREASE(spec) {
		t.Error("the shared spec changed")
	}
}

func TestRefuseRenegotiationWarning(t *testing.T) {
	for _, tc := range []struct {
		stack   Stack
		wantErr bool
	}{{OpenSSL3(), false}, {SunJSSE25(), false}, {Stack{}, true}} {
		c, rc := recordingClient(t, tc.stack)
		err := c.uRefuseRenegotiation()
		if (err != nil) != tc.wantErr {
			t.Errorf("mode %v: err = %v", tc.stack.Renegotiation, err)
		}
		if out := rc.written(); len(out) != 7 || out[5] != alertLevelWarning || alert(out[6]) != alertNoRenegotiation {
			t.Errorf("mode %v: wrote %x", tc.stack.Renegotiation, out)
		}
	}
}
