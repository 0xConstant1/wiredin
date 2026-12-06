package wiredin

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
	"golang.org/x/crypto/cryptobyte"
)

// realityAEAD is how Xray's REALITY client keys the session ID it seals.
func realityAEAD(t *testing.T, shared, random []byte) cipher.AEAD {
	t.Helper()
	key, err := hkdf.Key(sha256.New, shared, random[:20], "REALITY", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// helloKeyShares returns the X25519 public key of each key share group in a
// ClientHello message; for X25519MLKEM768 it is the share's X25519 part.
func helloKeyShares(t *testing.T, msg []byte) map[tls.CurveID][]byte {
	t.Helper()
	h, err := parseWireHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	body, ok := h.ext(51)
	if !ok {
		t.Fatal("no key_share")
	}
	var list cryptobyte.String
	if !body.ReadUint16LengthPrefixed(&list) {
		t.Fatal("malformed key_share")
	}
	out := map[tls.CurveID][]byte{}
	for !list.Empty() {
		var g uint16
		var data cryptobyte.String
		if !list.ReadUint16(&g) || !list.ReadUint16LengthPrefixed(&data) {
			t.Fatal("malformed key share")
		}
		switch tls.CurveID(g) {
		case tls.X25519:
			out[tls.X25519] = data
		case tls.X25519MLKEM768:
			out[tls.X25519MLKEM768] = data[len(data)-32:]
		}
	}
	return out
}

func profileWithShares(groups ...tls.CurveID) Profile {
	p := Chrome()
	spec := p.Spec
	p.Spec = func() *ClientHelloSpec {
		s := spec()
		for i, e := range s.Extensions {
			if _, ok := e.(*KeyShareExtension); ok {
				s.Extensions[i] = &KeyShareExtension{Groups: groups}
			}
		}
		return s
	}
	return p
}

func TestSessionIDHook(t *testing.T) {
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := testpeer.Start(t, nil)
	for _, c := range []struct {
		name    string
		profile Profile
		share   tls.CurveID // the share ECDH must use
	}{
		{"Chrome", Chrome(), tls.X25519},
		{"hybrid only", profileWithShares(tls.X25519MLKEM768), tls.X25519MLKEM768},
		{"X25519 first", profileWithShares(tls.X25519, tls.X25519MLKEM768), tls.X25519},
	} {
		t.Run(c.name, func(t *testing.T) {
			plain := []byte("0123456789abcdef")
			var seen HelloInfo
			hook := func(h HelloInfo) ([]byte, error) {
				seen = h
				shared, err := h.ECDH(server.PublicKey())
				if err != nil {
					return nil, err
				}
				return realityAEAD(t, shared, h.Random).Seal(nil, h.Random[20:], plain, h.Raw), nil
			}
			_, wc := dialRecorded(t, p, c.profile, WithSessionID(hook))
			_, stream := wc.all()
			_, msgs := plainHandshake(t, stream)
			sent := msgs[0]
			if !bytes.Equal(sent[6:38], seen.Random) {
				t.Fatal("Random is not the hello's random")
			}
			sid := bytes.Clone(sent[39:71])
			zeroed := bytes.Clone(sent)
			clear(zeroed[39:71])
			if !bytes.Equal(zeroed, seen.Raw) {
				t.Fatal("Raw is not the sent hello with its session ID zeroed")
			}
			shares := helloKeyShares(t, sent)
			if a, b := shares[tls.X25519], shares[tls.X25519MLKEM768]; c.name == "Chrome" && !bytes.Equal(a, b) {
				t.Error("Chrome's X25519 and X25519MLKEM768 shares carry different X25519 keys")
			}
			pub, err := ecdh.X25519().NewPublicKey(shares[c.share])
			if err != nil {
				t.Fatal(err)
			}
			shared, err := server.ECDH(pub)
			if err != nil {
				t.Fatal(err)
			}
			got, err := realityAEAD(t, shared, seen.Random).Open(nil, seen.Random[20:], sid, zeroed)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("the server cannot open the session ID: %q, %v", got, err)
			}
		})
	}
}

func dialHook(t *testing.T, p *testpeer.Peer, config *tls.Config, hook func(HelloInfo) ([]byte, error)) error {
	t.Helper()
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := UClient(nc, config, Chrome(), WithSessionID(hook))
	if err != nil {
		nc.Close()
		return err
	}
	defer c.Close()
	return c.Handshake()
}

func TestSessionIDHookErrors(t *testing.T) {
	p := testpeer.Start(t, nil)
	if err := dialHook(t, p, p.ClientConfig(), func(HelloInfo) ([]byte, error) { return make([]byte, 31), nil }); err == nil ||
		!strings.Contains(err.Error(), "32") {
		t.Errorf("31-byte session ID: %v", err)
	}
	boom := errors.New("boom")
	if err := dialHook(t, p, p.ClientConfig(), func(HelloInfo) ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Errorf("hook error: %v", err)
	}

	cache := tls.NewLRUClientSessionCache(1)
	config := p.ClientConfig()
	config.ClientSessionCache = cache
	c, err := dialPeer(t, p, config, Chrome())
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	c.Close()
	config = p.ClientConfig()
	config.ClientSessionCache = cache
	called := false
	if err := dialHook(t, p, config, func(HelloInfo) ([]byte, error) { called = true; return make([]byte, 32), nil }); err == nil || called || !strings.Contains(err.Error(), "resuming") {
		t.Errorf("resuming: err %v, hook called %v", err, called)
	}

	q := &tls.QUICConfig{TLSConfig: p.ClientConfig()}
	if _, err := QUICClient(q, ChromeQUIC(), WithSessionID(func(HelloInfo) ([]byte, error) { return nil, nil })); err == nil {
		t.Error("QUICClient took WithSessionID")
	}
	if _, err := QUICClient(q, ChromeQUIC(), WithServerSchemes(tls.Ed25519)); err == nil {
		t.Error("QUICClient took WithServerSchemes")
	}

	list, keys := echKeys(t, "public.example", 1)
	ep := echPeer(t, keys, nil)
	called = false
	if err := dialHook(t, ep, echConfig(ep, list), func(HelloInfo) ([]byte, error) { called = true; return make([]byte, 32), nil }); err == nil || called || !strings.Contains(err.Error(), "ECH") {
		t.Errorf("ECH: err %v, hook called %v", err, called)
	}
}

func TestHandshakeHellos(t *testing.T) {
	p := testpeer.Start(t, nil)
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		nc, err := net.Dial("tcp", p.Addr)
		if err != nil {
			t.Fatal(err)
		}
		wc := &writesConn{Conn: nc}
		var uc *UConn
		var ch, sh []byte
		config := p.ClientConfig()
		config.VerifyConnection = func(tls.ConnectionState) error {
			ch, sh = uc.HandshakeHellos()
			ch, sh = bytes.Clone(ch), bytes.Clone(sh)
			return nil
		}
		prof := Chrome()
		if version == tls.VersionTLS12 {
			prof = testProfile(func() *ClientHelloSpec { return testSpec(tls.VersionTLS12) })
		}
		uc, err = UClient(wc, config, prof)
		if err != nil {
			t.Fatal(err)
		}
		if err := uc.Handshake(); err != nil {
			t.Fatal(err)
		}
		_, stream := wc.all()
		if hello := records(t, stream)[0].payload; !bytes.Equal(ch, hello) {
			t.Errorf("%x: the ClientHello during the handshake is not the one sent", version)
		}
		if len(sh) < 4 || sh[0] != 2 {
			t.Errorf("%x: ServerHello %x", version, sh)
		}
		if a, b := uc.HandshakeHellos(); a != nil || b != nil {
			t.Errorf("%x: hellos still held after the handshake", version)
		}
		uc.Close()
	}
}

func TestSessionIDHookHelloRetry(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} })
	calls := 0
	sid := bytes.Repeat([]byte{7}, 32)
	_, wc := dialRecorded(t, p, Chrome(), WithSessionID(func(HelloInfo) ([]byte, error) { calls++; return sid, nil }))
	_, stream := wc.all()
	var hellos [][]byte
	for _, r := range records(t, stream) {
		if r.typ == 22 && r.payload[0] == 1 {
			hellos = append(hellos, r.payload)
		}
	}
	if calls != 1 || len(hellos) != 2 {
		t.Fatalf("%d hook calls, %d hellos; want 1 and 2", calls, len(hellos))
	}
	for i, h := range hellos {
		if !bytes.Equal(h[39:71], sid) {
			t.Errorf("hello %d carries session ID %x", i+1, h[39:71])
		}
	}
}
