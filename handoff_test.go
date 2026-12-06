package wiredin

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/chacha20poly1305"
)

// recordLayer is a minimal TLS 1.3 record layer over a handed-off connection.
type recordLayer struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordLayer(t *testing.T, suite uint16, secret []byte, seq uint64) *recordLayer {
	t.Helper()
	key, iv, err := TrafficKeys(suite, secret)
	if err != nil {
		t.Fatal(err)
	}
	var aead cipher.AEAD
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		aead, err = chacha20poly1305.New(key)
	} else {
		var b cipher.Block
		if b, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(b)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return &recordLayer{aead: aead, iv: iv, seq: seq}
}

func (l *recordLayer) nonce() []byte {
	n := bytes.Clone(l.iv)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], l.seq)
	for i := range s {
		n[len(n)-8+i] ^= s[i]
	}
	l.seq++
	return n
}

func (l *recordLayer) seal(data []byte) []byte {
	n := len(data) + 1 + l.aead.Overhead()
	hdr := []byte{23, 3, 3, byte(n >> 8), byte(n)}
	return l.aead.Seal(hdr, l.nonce(), append(bytes.Clone(data), 23), hdr)
}

// next reads one record and returns its content type and plaintext.
func (l *recordLayer) next(t *testing.T, r *bufio.Reader) (byte, []byte) {
	t.Helper()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatal(err)
	}
	pt, err := l.aead.Open(nil, l.nonce(), body, hdr)
	if err != nil {
		t.Fatal(err)
	}
	pt = bytes.TrimRight(pt, "\x00")
	return pt[len(pt)-1], pt[:len(pt)-1]
}

// echoHandedOff sends data through h's record layer and reads it back,
// skipping post-handshake messages.
func echoHandedOff(t *testing.T, h *Handoff, data []byte) {
	t.Helper()
	w := newRecordLayer(t, h.CipherSuite, h.WriteSecret, h.WriteSeq)
	rd := newRecordLayer(t, h.CipherSuite, h.ReadSecret, h.ReadSeq)
	if _, err := h.Conn.Write(w.seal(data)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(io.MultiReader(bytes.NewReader(h.Unread), h.Conn))
	var got []byte
	for len(got) < len(data) {
		typ, pt := rd.next(t, r)
		if typ == 23 {
			got = append(got, pt...)
		}
	}
	if !bytes.Equal(got, data) {
		t.Errorf("echo %q", got)
	}
}

func TestHandoffEcho(t *testing.T) {
	p := testpeer.Start(t, nil)
	for _, suite := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} {
		prof := testProfile(func() *ClientHelloSpec {
			s := testSpec(tls.VersionTLS13)
			s.CipherSuites = []uint16{suite}
			return s
		})
		c, err := dialPeer(t, p, nil, prof)
		if err != nil {
			t.Fatal(err)
		}
		h, err := c.Handoff()
		if err != nil {
			t.Fatal(err)
		}
		if h.Version != tls.VersionTLS13 || h.CipherSuite != suite || len(h.Buffered) != 0 {
			t.Errorf("%#04x: handoff %+v", suite, h)
		}
		echoHandedOff(t, h, []byte("handed off"))
		h.Conn.Close()
	}
}

func TestHandoffState(t *testing.T) {
	p := testpeer.Start(t, nil)
	c, err := dialPeer(t, p, nil, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(c, one); err != nil {
		t.Fatal(err)
	}
	h, err := c.Handoff()
	if err != nil {
		t.Fatal(err)
	}
	if string(h.Buffered) != "123456789" {
		t.Errorf("Buffered %q", h.Buffered)
	}
	if _, err := c.Handoff(); err == nil {
		t.Error("handed off twice")
	}
	if _, err := c.Read(one); !errors.Is(err, ErrHandedOff) {
		t.Errorf("Read: %v", err)
	}
	if _, err := c.Write(one); !errors.Is(err, ErrHandedOff) {
		t.Errorf("Write: %v", err)
	}
	if err := c.CloseWrite(); !errors.Is(err, ErrHandedOff) {
		t.Errorf("CloseWrite: %v", err)
	}
	if err := c.Close(); !errors.Is(err, ErrHandedOff) {
		t.Errorf("Close: %v", err)
	}
	echoHandedOff(t, h, []byte("still open"))
	h.Conn.Close()

	tls12, err := dialPeer(t, p, nil, testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) }))
	if err != nil {
		t.Fatal(err)
	}
	defer tls12.Close()
	if _, err := tls12.Handoff(); err == nil {
		t.Error("handed off a TLS 1.2 connection")
	}
	fresh, err := UClient(nil, p.ClientConfig(), tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Handoff(); err == nil {
		t.Error("handed off before the handshake")
	}
	if _, _, err := TrafficKeys(0x1301+0x100, []byte{1}); err == nil {
		t.Error("TrafficKeys took a TLS 1.2 suite")
	}
}
