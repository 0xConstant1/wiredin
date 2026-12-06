package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/xtls/reality"
)

const serverName = "example.test"

// target is the site REALITY passes for: a TLS 1.3 server it forwards
// unauthenticated clients to.
func target(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		// REALITY pads its handshake to the target's record sizes, so the
		// target's certificate must outweigh an ML-DSA-65 signature, as a
		// real site's chain does.
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, Value: make([]byte, 6000)}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String()
}

type server struct {
	addr    string
	pub     []byte
	shortID [8]byte
	mldsa   *mldsa.PublicKey
}

// start runs a REALITY server that echoes what authenticated clients send.
func start(t *testing.T, withMLDSA bool) server {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := server{pub: priv.PublicKey().Bytes(), shortID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	var dialer net.Dialer
	config := &reality.Config{
		DialContext:            dialer.DialContext,
		Type:                   "tcp",
		Dest:                   target(t),
		ServerNames:            map[string]bool{serverName: true},
		PrivateKey:             priv,
		ShortIds:               map[[8]byte]bool{s.shortID: true},
		MaxTimeDiff:            time.Minute,
		SessionTicketsDisabled: true,
	}
	if withMLDSA {
		if config.Mldsa65Key, err = mldsa.GenerateKey(mldsa.MLDSA65()); err != nil {
			t.Fatal(err)
		}
		s.mldsa = config.Mldsa65Key.PublicKey()
	}
	reality.DetectPostHandshakeRecordsLens(config) // as Xray does at startup
	// The server holds handshakes until the probe is done; wait for it here.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		done := true
		for alpn := range 3 {
			v, _ := reality.GlobalPostHandshakeRecordsLens.Load(fmt.Sprintf("%s %s %d", config.Dest, serverName, alpn))
			if _, ok := v.([]int); !ok {
				done = false
			}
		}
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("REALITY's probe of the target did not finish")
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				rc, err := reality.Server(context.Background(), c, config)
				if err != nil {
					return
				}
				defer rc.Close()
				buf := make([]byte, 1024)
				for {
					n, err := rc.Read(buf)
					if err != nil {
						return
					}
					if _, err := rc.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	s.addr = l.Addr().String()
	return s
}

var errNotREALITY = errors.New("the server did not prove it holds the REALITY key")

// dial authenticates to s as Xray's REALITY client does: the session ID
// carries the client's short ID sealed under a key from ECDH with the
// server's static key, and the server proves it derived the same key with
// an HMAC of its certificate's key, plus an ML-DSA-65 signature over both
// hellos when s has an ML-DSA key.
func dial(t *testing.T, s server, p wiredin.Profile, shortID [8]byte, opts ...wiredin.Option) error {
	t.Helper()
	nc, err := net.DialTimeout("tcp", s.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(10 * time.Second))
	serverKey, err := ecdh.X25519().NewPublicKey(s.pub)
	if err != nil {
		t.Fatal(err)
	}
	var authKey []byte
	sessionID := func(h wiredin.HelloInfo) ([]byte, error) {
		shared, err := h.ECDH(serverKey)
		if err != nil {
			return nil, err
		}
		if authKey, err = hkdf.Key(sha256.New, shared, h.Random[:20], "REALITY", 32); err != nil {
			return nil, err
		}
		plain := make([]byte, 16)
		copy(plain, []byte{26, 1, 1, 0})
		binary.BigEndian.PutUint32(plain[4:], uint32(time.Now().Unix()))
		copy(plain[8:], shortID[:])
		block, err := aes.NewCipher(authKey)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, h.Random[20:], plain, h.Raw), nil
	}
	var uc *wiredin.UConn
	config := &tls.Config{
		ServerName:             serverName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errNotREALITY
			}
			h := hmac.New(sha512.New, authKey)
			h.Write(pub)
			if !bytes.Equal(h.Sum(nil), cert.Signature) {
				return errNotREALITY
			}
			if s.mldsa == nil {
				return nil
			}
			if len(cert.Extensions) == 0 {
				return errNotREALITY
			}
			ch, sh := uc.HandshakeHellos()
			h.Write(ch)
			h.Write(sh)
			if mldsa.Verify(s.mldsa, h.Sum(nil), cert.Extensions[0].Value, nil) != nil {
				return errNotREALITY
			}
			return nil
		},
	}
	uc, err = wiredin.UClient(nc, config, p, append(opts, wiredin.WithSessionID(sessionID))...)
	if err != nil {
		t.Fatal(err)
	}
	if err := uc.Handshake(); err != nil {
		return err
	}
	if _, err := uc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(uc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q, %v", buf, err)
	}
	return nil
}

// ed25519OK accepts the Ed25519 signature of REALITY's certificate, which a
// browser's hello does not offer.
var ed25519OK = wiredin.WithServerSchemes(tls.Ed25519)

func TestREALITYNeedsServerSchemes(t *testing.T) {
	s := start(t, false)
	err := dial(t, s, wiredin.Chrome(), s.shortID)
	if err == nil || !strings.Contains(err.Error(), "invalid signature algorithm") {
		t.Fatalf("got %v, want Chrome to refuse an Ed25519 signature it did not offer", err)
	}
}

func withShares(groups ...tls.CurveID) wiredin.Profile {
	p := wiredin.Chrome()
	spec := p.Spec
	p.Spec = func() *wiredin.ClientHelloSpec {
		s := spec()
		for i, e := range s.Extensions {
			if _, ok := e.(*wiredin.KeyShareExtension); ok {
				s.Extensions[i] = &wiredin.KeyShareExtension{Groups: groups}
			}
		}
		return s
	}
	return p
}

func TestREALITY(t *testing.T) {
	profiles := []struct {
		name string
		p    wiredin.Profile
	}{
		{"Chrome", wiredin.Chrome()},
		{"Edge", wiredin.Edge()},
		{"Firefox", wiredin.Firefox()},
		{"Safari", wiredin.Safari()},
		{"Android", wiredin.Android()},
		{"hybrid share only", withShares(tls.X25519MLKEM768)},
	}
	for _, withMLDSA := range []bool{false, true} {
		s := start(t, withMLDSA)
		for _, c := range profiles {
			name := c.name
			if withMLDSA {
				name += " ML-DSA"
			}
			t.Run(name, func(t *testing.T) {
				if err := dial(t, s, c.p, s.shortID, ed25519OK); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestREALITYRandomized(t *testing.T) {
	s := start(t, false)
	for i := range 32 {
		seed := wiredin.Seed{byte(i)}
		if err := dial(t, s, wiredin.Randomized(seed, i%2 == 0), s.shortID, ed25519OK); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
}

// TestREALITYFallback: a client REALITY does not authenticate reaches the
// target, whose certificate fails the client's check.
func TestREALITYFallback(t *testing.T) {
	s := start(t, false)
	for _, c := range []struct {
		name    string
		p       wiredin.Profile
		shortID [8]byte
	}{
		{"unknown short ID", wiredin.Chrome(), [8]byte{9}},
		// REALITY requires an X25519MLKEM768 share, ahead of any X25519 one.
		{"X25519 share only", withShares(tls.X25519), s.shortID},
		{"X25519 share first", withShares(tls.X25519, tls.X25519MLKEM768), s.shortID},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := dial(t, s, c.p, c.shortID, ed25519OK); !errors.Is(err, errNotREALITY) {
				t.Fatalf("got %v, want %v", err, errNotREALITY)
			}
		})
	}
}
