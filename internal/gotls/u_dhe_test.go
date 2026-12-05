package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	mathrand "math/rand/v2"
	"slices"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

func TestDHEClientKeyExchange(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &rsaKey.PublicKey}

	for _, tc := range []struct {
		name string
		p    *big.Int
		want CurveID
	}{
		{"ffdhe2048", ffdhePrime(0x0100), 0x0100},
		{"rfc3526-2048", rfc3526Group14(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grp, err := newDHGroup(tc.p.Bytes(), []byte{2}, 0)
			if err != nil {
				t.Fatal(err)
			}
			server, err := grp.generateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var b cryptobyte.Builder
			for _, v := range [][]byte{tc.p.Bytes(), {2}, server.pub} {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(v) })
			}
			params := b.BytesOrPanic()

			hello := &clientHelloMsg{random: make([]byte, 32), supportedSignatureAlgorithms: []SignatureScheme{PSSWithSHA256, PKCS1WithSHA256}}
			sh := &serverHelloMsg{random: make([]byte, 32)}
			rand.Read(hello.random)
			rand.Read(sh.random)
			digest := sha256.Sum256(slices.Concat(hello.random, sh.random, params))
			sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			b = cryptobyte.Builder{}
			b.AddBytes(params)
			b.AddUint16(uint16(PKCS1WithSHA256))
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })
			skx := &serverKeyExchangeMsg{key: b.BytesOrPanic()}

			ka := dheRSAKA(VersionTLS12).(*dheKeyAgreement)
			if err := ka.processServerKeyExchange(&Config{}, hello, sh, cert, skx); err != nil {
				t.Fatal(err)
			}
			if ka.group != tc.want {
				t.Fatalf("group %v, want %v", ka.group, tc.want)
			}
			pms, ckx, err := ka.generateClientKeyExchange(&Config{}, hello, cert)
			if err != nil {
				t.Fatal(err)
			}
			s := cryptobyte.String(ckx.ciphertext)
			var yc cryptobyte.String
			if !s.ReadUint16LengthPrefixed(&yc) || !s.Empty() {
				t.Fatal("bad ClientKeyExchange")
			}
			z, err := server.shared(yc)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pms, bytes.TrimLeft(z, "\x00")) {
				t.Fatal("premaster secrets differ")
			}

			// A tampered signature is rejected.
			skx.key[len(skx.key)-1] ^= 1
			if err := dheRSAKA(VersionTLS12).processServerKeyExchange(&Config{}, hello, sh, cert, skx); err == nil {
				t.Fatal("bad signature accepted")
			}
		})
	}
	for _, id := range []uint16{0x009e, 0x009f, 0xccaa, 0x0067, 0x006b, 0x0033, 0x0039, 0x003d, 0xc024, 0xc028} {
		if cipherSuiteByID(id) == nil {
			t.Errorf("suite %#04x not registered", id)
		}
	}
}

// rfc3526Group14 is the 2048-bit MODP group, not an ffdhe group.
func rfc3526Group14() *big.Int {
	p, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
	return p
}

func signedDHESKX(t *testing.T, key *rsa.PrivateKey, hello *clientHelloMsg, sh *serverHelloMsg, params []byte) *serverKeyExchangeMsg {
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

func dheParams(p, g, y []byte) []byte {
	var b cryptobyte.Builder
	for _, v := range [][]byte{p, g, y} {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(v) })
	}
	return b.BytesOrPanic()
}

func TestDHEServerKeyExchangeChecks(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	hello := &clientHelloMsg{random: make([]byte, 32), supportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256}}
	sh := &serverHelloMsg{random: make([]byte, 32)}

	p2048 := ffdhePrime(0x0100).Bytes()
	pMinus1 := new(big.Int).Sub(ffdhePrime(0x0100), big.NewInt(1)).Bytes()
	q1024, err := rand.Prime(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	p1024 := q1024.Bytes()

	for _, tc := range []struct {
		name             string
		params           []byte
		minBits, maxBits int
		ok               bool
	}{
		{"ffdhe2048", dheParams(p2048, []byte{2}, []byte{3}), 0, 0, true},
		{"y = 0", dheParams(p2048, []byte{2}, []byte{0}), 0, 0, false},
		{"y = 1", dheParams(p2048, []byte{2}, []byte{1}), 0, 0, false},
		{"y = p-1", dheParams(p2048, []byte{2}, pMinus1), 0, 0, false},
		{"y = p", dheParams(p2048, []byte{2}, p2048), 0, 0, false},
		{"y empty", dheParams(p2048, []byte{2}, nil), 0, 0, false},
		{"g = 1", dheParams(p2048, []byte{1}, []byte{3}), 0, 0, false},
		{"g empty", dheParams(p2048, nil, []byte{3}), 0, 0, false},
		{"p even", dheParams(append(slices.Clone(p2048[:255]), 0xfe), []byte{2}, []byte{3}), 0, 0, false},
		{"p empty", dheParams(nil, []byte{2}, []byte{3}), 0, 0, false},
		{"1024-bit, OpenSSL default", dheParams(p1024, []byte{2}, []byte{3}), 0, 0, false},
		{"1024-bit, JSSE bounds", dheParams(p1024, []byte{2}, []byte{3}), 1024, 8192, true},
		{"2048-bit over a 1536 max", dheParams(p2048, []byte{2}, []byte{3}), 1024, 1536, false},
	} {
		ka := dheRSAKA(VersionTLS12).(*dheKeyAgreement)
		ka.minBits, ka.maxBits = tc.minBits, tc.maxBits
		err := ka.processServerKeyExchange(&Config{}, hello, sh, cert, signedDHESKX(t, key, hello, sh, tc.params))
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v", tc.name, err)
		}
	}

	full := signedDHESKX(t, key, hello, sh, dheParams(p2048, []byte{2}, []byte{3})).key
	for n := range len(full) {
		ka := dheRSAKA(VersionTLS12).(*dheKeyAgreement)
		if err := ka.processServerKeyExchange(&Config{}, hello, sh, cert, &serverKeyExchangeMsg{key: full[:n]}); err == nil {
			t.Fatalf("truncated to %d bytes: accepted", n)
		}
	}
}

func TestDHESizeAlerts(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	hello := &clientHelloMsg{random: make([]byte, 32), supportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256}}
	sh := &serverHelloMsg{random: make([]byte, 32)}
	odd := func(bits int) []byte {
		p := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		return p.Add(p, big.NewInt(1)).Bytes()
	}
	for _, tc := range []struct {
		name         string
		bits         int
		small, large alert
		want         alert
	}{
		{"small, OpenSSL", 1024, 0, 0, alertHandshakeFailure},
		{"large, OpenSSL", 10008, 0, 0, alertIllegalParameter},
		{"small, SunJSSE", 1024, alertInsufficientSecurity, alertInternalError, alertInsufficientSecurity},
		{"large, SunJSSE", 10008, alertInsufficientSecurity, alertInternalError, alertInternalError},
	} {
		alerts := AlertMap{}
		if tc.small != 0 {
			alerts[FailureDHEPrimeTooSmall] = uint8(tc.small)
		}
		if tc.large != 0 {
			alerts[FailureDHEPrimeTooLarge] = uint8(tc.large)
		}
		c := &Conn{u: &uState{stack: Stack{Alerts: alerts}}}
		ka := dheRSAKA(VersionTLS12)
		c.uKeyAgreement(ka)
		skx := signedDHESKX(t, key, hello, sh, dheParams(odd(tc.bits), []byte{2}, []byte{3}))
		err := ka.processServerKeyExchange(&Config{}, hello, sh, cert, skx)
		if err == nil {
			t.Fatalf("%s: accepted", tc.name)
		}
		if got := c.uKeyExchangeAlert(err, alertIllegalParameter); got != tc.want {
			t.Errorf("%s: alert %v, want %v (%v)", tc.name, got, tc.want, err)
		}
	}
	if got := (&Conn{}).uKeyExchangeAlert(errServerKeyExchange, alertIllegalParameter); got != alertIllegalParameter {
		t.Errorf("other errors: alert %v", got)
	}
}

func TestDHEBoundsFromStack(t *testing.T) {
	for _, tc := range []struct {
		stack        Stack
		min, max     int
		small, large alert
	}{
		{SunJSSE25(), 1024, 8192, alertIllegalParameter, alertIllegalParameter},
		{Stack{}, 2048, 10000, alertHandshakeFailure, alertIllegalParameter},
	} {
		c := &Conn{u: &uState{stack: tc.stack}}
		ka := dheRSAKA(VersionTLS12)
		c.uKeyAgreement(ka)
		d := ka.(*dheKeyAgreement)
		if d.minBits != tc.min || d.maxBits != tc.max || d.tooSmallAlert != tc.small || d.tooLargeAlert != tc.large {
			t.Errorf("%+v: got %d..%d alerts %v/%v", tc.stack, d.minBits, d.maxBits, d.tooSmallAlert, d.tooLargeAlert)
		}
	}
	(&Conn{}).uKeyAgreement(dheRSAKA(VersionTLS12)) // a stock Conn has no uState
}

func TestDHESignatureMatchesECDHE(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &rsaKey.PublicKey}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	params := append([]byte{3, 0, byte(X25519), byte(len(pub))}, pub...)
	hello := &clientHelloMsg{random: make([]byte, 32), supportedCurves: []CurveID{X25519},
		supportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256, PSSWithSHA256}}
	sh := &serverHelloMsg{random: make([]byte, 32)}
	rand.Read(hello.random)
	rand.Read(sh.random)

	sign := func(version uint16, alg SignatureScheme, signed []byte) []byte {
		var sig []byte
		switch {
		case version < VersionTLS12:
			sig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.MD5SHA1, signed)
		case alg == PSSWithSHA256:
			d := sha256.Sum256(signed)
			sig, err = rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		default:
			d := sha256.Sum256(signed)
			sig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		}
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	for _, tc := range []struct {
		name    string
		version uint16
		alg     SignatureScheme
		isRSA   bool
		tamper  bool
		offered bool
	}{
		{"pkcs1", VersionTLS12, PKCS1WithSHA256, true, false, true},
		{"pss", VersionTLS12, PSSWithSHA256, true, false, true},
		{"tampered", VersionTLS12, PKCS1WithSHA256, true, true, true},
		{"not offered", VersionTLS12, PKCS1WithSHA384, true, false, false},
		{"ECDSA suite", VersionTLS12, PKCS1WithSHA256, false, false, true},
		{"TLS 1.1", VersionTLS11, 0, true, false, true},
		{"TLS 1.1 tampered", VersionTLS11, 0, true, true, true},
	} {
		var signed []byte
		if tc.version >= VersionTLS12 {
			signed = slices.Concat(hello.random, sh.random, params)
		} else {
			signed = hashForServerKeyExchange(signaturePKCS1v15, hello.random, sh.random, params)
		}
		sig := sign(tc.version, tc.alg, signed)
		if tc.tamper {
			sig[len(sig)-1] ^= 1
		}
		var b cryptobyte.Builder
		b.AddBytes(params)
		if tc.version >= VersionTLS12 {
			b.AddUint16(uint16(tc.alg))
		}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })
		skx := &serverKeyExchangeMsg{key: b.BytesOrPanic()}

		ka := &ecdheKeyAgreement{version: tc.version, isRSA: tc.isRSA}
		goErr := ka.processServerKeyExchange(&Config{}, hello, sh, cert, skx)
		ourErr := uVerifyServerKeyExchangeSignature(tc.version, tc.isRSA, tc.alg, hello, sh, cert, params, sig)
		if (goErr == nil) != (ourErr == nil) {
			t.Errorf("%s: crypto/tls %v, ours %v", tc.name, goErr, ourErr)
		}
		if want := !tc.tamper && tc.offered && tc.isRSA; (ourErr == nil) != want {
			t.Errorf("%s: ours %v, want success %v", tc.name, ourErr, want)
		}
	}
}

// TestDHEClientPublicIsPadded checks Yc is as long as p, as OpenSSL sends it,
// even when it has leading zeros.
func TestDHEClientPublicIsPadded(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	hello := &clientHelloMsg{random: make([]byte, 32), supportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256}}
	sh := &serverHelloMsg{random: make([]byte, 32)}
	grp := ffdheGroup(0x0100)
	seed := func(i byte) *mathrand.ChaCha8 { return mathrand.NewChaCha8([32]byte{i}) }
	var i byte
	for ; ; i++ {
		k, err := grp.generateKey(seed(i))
		if err != nil {
			t.Fatal(err)
		}
		if k.pub[0] == 0 {
			break
		}
		if i == 255 {
			t.Skip("no seed gives a leading zero")
		}
	}
	server, err := grp.generateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	skx := signedDHESKX(t, key, hello, sh, dheParams(grp.pInt.Bytes(), []byte{2}, server.pub))
	ka := dheRSAKA(VersionTLS12)
	if err := ka.processServerKeyExchange(&Config{Rand: seed(i)}, hello, sh, cert, skx); err != nil {
		t.Fatal(err)
	}
	_, ckx, err := ka.generateClientKeyExchange(&Config{}, hello, cert)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(ckx.ciphertext)-2, grp.size(); got != want {
		t.Fatalf("Yc is %d bytes, want %d", got, want)
	}
}
