package tls

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func readPEMCert(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "uextra", name))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	return blk.Bytes
}

func TestBrainpoolCurveParameters(t *testing.T) {
	for _, c := range brainpoolCurves() {
		if !c.onCurve(c.gx, c.gy) {
			t.Fatalf("%s: generator not on curve", c.name)
		}
		if x, _ := c.scalarMult(c.gx, c.gy, c.n); x != nil {
			t.Fatalf("%s: n*G is not the point at infinity", c.name)
		}
	}
}

func TestExtraCertificatesAndSignatures(t *testing.T) {
	msg := []byte("hello brainpool")
	digest := sha256.Sum256(msg)
	for _, name := range []string{"brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"} {
		certs, err := parseLeaf(readPEMCert(t, name+".pem"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pub, ok := certs[0].PublicKey.(*brainpoolPublicKey)
		if !ok {
			t.Fatalf("%s: key is %T", name, certs[0].PublicKey)
		}
		if err := certs[0].CheckSignatureFrom(certs[0]); err == nil {
			// Self-signed with a brainpool key: x509 can't check it, which is fine.
			t.Logf("%s: x509 checked the self-signature", name)
		}
		sig, _ := os.ReadFile(filepath.Join("testdata", "uextra", name+".sig"))
		if handled, err := uVerifyHandshakeSignature(signatureECDSA, pub, crypto.SHA256, digest[:], sig); !handled || err != nil {
			t.Fatalf("%s: verify: %v %v", name, handled, err)
		}
		digest[0] ^= 1
		if _, err := uVerifyHandshakeSignature(signatureECDSA, pub, crypto.SHA256, digest[:], sig); err == nil {
			t.Fatalf("%s: verified a wrong digest", name)
		}
		digest[0] ^= 1
	}

	certs, err := parseLeaf(readPEMCert(t, "ed448.pem"))
	if err != nil {
		t.Fatal(err)
	}
	edPub, ok := certs[0].PublicKey.(ed448.PublicKey)
	if !ok {
		t.Fatalf("ed448 key is %T", certs[0].PublicKey)
	}
	sig, _ := os.ReadFile(filepath.Join("testdata", "uextra", "ed448.sig"))
	if _, err := uVerifyHandshakeSignature(signatureEd448, edPub, directSigning, msg, sig); err != nil {
		t.Fatal(err)
	}

	certs, err = parseLeaf(readPEMCert(t, "rsapss.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := certs[0].PublicKey.(rsaPSSPublicKey); !ok {
		t.Fatalf("RSA-PSS key is %T", certs[0].PublicKey)
	}

	certs, err = parseLeaf(readPEMCert(t, "negserial.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if certs[0].SerialNumber.Int64() != -4660 {
		t.Fatalf("serial %v", certs[0].SerialNumber)
	}
	if err := certs[0].CheckSignatureFrom(certs[0]); err != nil {
		t.Fatalf("original TBS lost: %v", err)
	}

	// An unparseable intermediate fails the handshake.
	client, server := net.Pipe()
	defer client.Close()
	go io.Copy(io.Discard, server)
	c := &Conn{conn: client, config: &Config{InsecureSkipVerify: true}, u: &uState{}}
	leaf := readPEMCert(t, "negserial.pem")
	if err := c.verifyServerCertificate([][]byte{leaf, {0x30, 0x03, 0x02, 0x01, 0x01}}); err == nil || !strings.Contains(err.Error(), "failed to parse") {
		t.Fatalf("bad intermediate: %v", err)
	}
}

func parseLeaf(der []byte) ([]*x509.Certificate, error) {
	cert, err := (&Conn{u: &uState{}}).uNewCert(der)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{cert}, nil
}

func pssSPKI(pub *rsa.PublicKey, params []byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oidPublicKeyRSAPSS)
			b.AddBytes(params)
		})
		b.AddASN1BitString(x509.MarshalPKCS1PublicKey(pub))
	})
	return b.BytesOrPanic()
}

func pssParams(hash, mgfHash asn1.ObjectIdentifier, salt int64) []byte {
	ctx := func(n int) cbasn1.Tag { return cbasn1.Tag(n).ContextSpecific().Constructed() }
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(ctx(0), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(hash) })
		})
		b.AddASN1(ctx(1), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidMGF1)
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(mgfHash) })
			})
		})
		b.AddASN1(ctx(2), func(b *cryptobyte.Builder) { b.AddASN1Int64(salt) })
	})
	return b.BytesOrPanic()
}

func TestRSAPSSKeyParameters(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sha256OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	sha512OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	for _, tc := range []struct {
		name    string
		params  []byte
		schemes []SignatureScheme // nil: parsing fails
	}{
		{"unrestricted", nil, []SignatureScheme{pssPSSWithSHA256, pssPSSWithSHA384, pssPSSWithSHA512}},
		{"sha256 salt 32", pssParams(sha256OID, sha256OID, 32), []SignatureScheme{pssPSSWithSHA256}},
		{"sha512 salt 0", pssParams(sha512OID, sha512OID, 0), []SignatureScheme{pssPSSWithSHA512}},
		{"sha256 salt 33", pssParams(sha256OID, sha256OID, 33), []SignatureScheme{}},
		{"defaults (sha1)", []byte{0x30, 0x00}, []SignatureScheme{}},
		{"mgf1 hash differs", pssParams(sha256OID, sha512OID, 32), nil},
		{"trailing junk", append(pssParams(sha256OID, sha256OID, 32), 0), nil},
	} {
		pub, err := parseExtraPublicKey(pssSPKI(&priv.PublicKey, tc.params))
		if tc.schemes == nil {
			if err == nil {
				t.Errorf("%s: parsed", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		schemes := signatureSchemesForPublicKey(VersionTLS13, pub)
		if !slices.Equal(schemes, tc.schemes) && !(len(schemes) == 0 && len(tc.schemes) == 0) {
			t.Errorf("%s: schemes %v, want %v", tc.name, schemes, tc.schemes)
		}
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
			d := h.New()
			d.Write([]byte("signed"))
			digest := d.Sum(nil)
			sig, err := rsa.SignPSS(rand.Reader, priv, h, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			if err != nil {
				t.Fatal(err)
			}
			_, err = uVerifyHandshakeSignature(signatureRSAPSS, pub, h, digest, sig)
			scheme := map[crypto.Hash]SignatureScheme{crypto.SHA256: pssPSSWithSHA256, crypto.SHA512: pssPSSWithSHA512}[h]
			if allowed := slices.Contains(tc.schemes, scheme); (err == nil) != allowed {
				t.Errorf("%s: %v signature: err %v, allowed %v", tc.name, h, err, allowed)
			}
		}
	}
}

func TestSchemeMatchesKey(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, pssKey := &priv.PublicKey, rsaPSSPublicKey{PublicKey: &priv.PublicKey}
	for _, tc := range []struct {
		alg  SignatureScheme
		pub  any
		want bool
	}{
		{PSSWithSHA256, rsaKey, true},
		{PKCS1WithSHA256, rsaKey, true},
		{pssPSSWithSHA256, rsaKey, false},
		{pssPSSWithSHA256, pssKey, true},
		{PSSWithSHA256, pssKey, false},
		{brainpoolP256WithSHA256, &brainpoolPublicKey{curve: brainpoolCurves()[0]}, false},
		{ECDSAWithP256AndSHA256, &brainpoolPublicKey{curve: brainpoolCurves()[0]}, true},
	} {
		if got := uSchemeMatchesKey(tc.alg, tc.pub); got != tc.want {
			t.Errorf("%v with %T: %v, want %v", tc.alg, tc.pub, got, tc.want)
		}
	}
}

func TestRSAPSSKeySizeLimit(t *testing.T) {
	huge := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 17000), E: 65537}
	huge.N.Add(huge.N, big.NewInt(1))
	if _, ok := checkKeySize(huge.N.BitLen()); ok {
		t.Fatal("17001-bit key within the limit")
	}
	client, server := net.Pipe()
	defer client.Close()
	go io.Copy(io.Discard, server) // takes the alert
	c := &Conn{conn: client, config: &Config{InsecureSkipVerify: true}, u: &uState{}}
	der := selfSignedWithKey(t, pssSPKI(huge, nil))
	if err := c.verifyServerCertificate([][]byte{der}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("huge RSA-PSS key: %v", err)
	}
}

// selfSignedWithKey returns a certificate with spki and a bad signature.
func selfSignedWithKey(t *testing.T, spki []byte) []byte {
	t.Helper()
	tmpl, err := x509.ParseCertificate(mustSelfSigned(t))
	if err != nil {
		t.Fatal(err)
	}
	in := cryptobyte.String(tmpl.RawTBSCertificate)
	var tbs cryptobyte.String
	in.ReadASN1(&tbs, cbasn1.SEQUENCE)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for i := 0; !tbs.Empty(); i++ {
				var e cryptobyte.String
				var tag cbasn1.Tag
				tbs.ReadAnyASN1Element(&e, &tag)
				if i == 6 { // version, serial, sigalg, issuer, validity, subject, SPKI
					b.AddBytes(spki)
				} else {
					b.AddBytes(e)
				}
			}
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11})
			b.AddASN1NULL()
		})
		b.AddASN1BitString([]byte{0})
	})
	return b.BytesOrPanic()
}

func mustSelfSigned(t *testing.T) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPlaceholderSPKIParses(t *testing.T) {
	if _, err := x509.ParsePKIXPublicKey(placeholderSPKI); err != nil {
		t.Fatal(err)
	}
}

func TestTLS13ServerSchemesAreOffered(t *testing.T) {
	offered := []SignatureScheme{ECDSAWithP256AndSHA256, PSSWithSHA256, ed448Scheme}
	got := tls13ServerSignatureSchemes(VersionTLS13, offered)
	for _, s := range got {
		if !slices.Contains(offered, s) {
			t.Errorf("accepts %v, which was not offered", s)
		}
	}
	for _, s := range offered {
		if !slices.Contains(got, s) {
			t.Errorf("rejects offered %v", s)
		}
	}
	if got := tls13ServerSignatureSchemes(VersionTLS13, []SignatureScheme{PKCS1WithSHA256}); len(got) != 0 {
		t.Errorf("PKCS #1 v1.5 accepted in TLS 1.3: %v", got)
	}
}

func TestStockClientParsesCertificatesAsGo(t *testing.T) {
	for _, name := range []string{"negserial.pem", "brainpoolP256r1.pem", "ed448.pem", "rsapss.pem"} {
		der := readPEMCert(t, name)
		for _, u := range []*uState{nil, {}} {
			client, server := net.Pipe()
			go io.Copy(io.Discard, server)
			c := &Conn{conn: client, config: &Config{InsecureSkipVerify: true}, u: u, vers: VersionTLS13}
			err := c.verifyServerCertificate([][]byte{der})
			client.Close()
			_, goErr := x509.ParseCertificate(der)
			switch {
			case u != nil && err != nil:
				t.Errorf("%s with a spec: %v", name, err)
			case u == nil && goErr != nil && (err == nil || !strings.Contains(err.Error(), "failed to parse")):
				t.Errorf("%s, stock: %v, want crypto/x509's parse error", name, err)
			case u == nil && goErr == nil && (err == nil || !strings.Contains(err.Error(), "unsupported type of public key")):
				t.Errorf("%s, stock: %v, want unsupported key type", name, err)
			}
		}
	}
}
