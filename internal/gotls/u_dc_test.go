package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// makeDCLeaf returns a self-signed RSA leaf for peer.test, with
// DelegationUsage when delegation is set.
func makeDCLeaf(t *testing.T, delegation bool) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "peer.test"},
		DNSNames:     []string{"peer.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if delegation {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: uOIDDelegationUsage, Value: []byte{5, 0}}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, key
}

func dcKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// makeDelegatedCredential returns a credential for dcKey, valid until
// valid from now, signed by leafKey with alg.
func makeDelegatedCredential(leaf *x509.Certificate, leafKey crypto.Signer, dcKey crypto.Signer, alg, verifyAlg SignatureScheme, valid time.Duration) []byte {
	spki, err := x509.MarshalPKIXPublicKey(dcKey.Public())
	if err != nil {
		panic(err)
	}
	var cred cryptobyte.Builder
	cred.AddUint32(uint32(time.Now().Add(valid).Sub(leaf.NotBefore) / time.Second))
	cred.AddUint16(uint16(verifyAlg))
	cred.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(spki) })
	c := cred.BytesOrPanic()
	msg := append(bytes.Repeat([]byte{0x20}, 64), "TLS, server delegated credentials\x00"...)
	msg = append(append(append(msg, leaf.Raw...), c...), byte(alg>>8), byte(alg))
	sigType, h, err := typeAndHashFromSignatureScheme(alg)
	if err != nil {
		panic(err)
	}
	var opts crypto.SignerOpts = h
	if sigType == signatureRSAPSS {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	digest := msg
	if h != directSigning {
		hh := h.New()
		hh.Write(msg)
		digest = hh.Sum(nil)
	}
	sig, err := leafKey.Sign(rand.Reader, digest, opts)
	if err != nil {
		panic(err)
	}
	var b cryptobyte.Builder
	b.AddBytes(c)
	b.AddUint16(uint16(alg))
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })
	return b.BytesOrPanic()
}

func TestDelegatedCredentialInvalid(t *testing.T) {
	leaf, leafKey := makeDCLeaf(t, true)
	plain, plainKey := makeDCLeaf(t, false)
	key := dcKey(t)
	const pss, p256, p384 = PSSWithSHA256, ECDSAWithP256AndSHA256, ECDSAWithP384AndSHA384
	sigalgs := []SignatureScheme{p256, pss}
	for _, tc := range []struct {
		name    string
		leaf    *x509.Certificate
		dc      []byte
		cvAlg   SignatureScheme
		offered []SignatureScheme
		ok      bool
	}{
		{"valid", leaf, makeDelegatedCredential(leaf, leafKey, key, pss, p256, time.Hour), p256, []SignatureScheme{p256}, true},
		{"expired", leaf, makeDelegatedCredential(leaf, leafKey, key, pss, p256, -time.Minute), p256, []SignatureScheme{p256}, false},
		{"over 7 days", leaf, makeDelegatedCredential(leaf, leafKey, key, pss, p256, 8*24*time.Hour), p256, []SignatureScheme{p256}, false},
		{"unoffered verify algorithm", leaf, makeDelegatedCredential(leaf, leafKey, key, pss, p256, time.Hour), p256, []SignatureScheme{p384}, false},
		{"CertificateVerify algorithm differs", leaf, makeDelegatedCredential(leaf, leafKey, key, pss, p256, time.Hour), p384, []SignatureScheme{p256, p384}, false},
		{"leaf without DelegationUsage", plain, makeDelegatedCredential(plain, plainKey, key, pss, p256, time.Hour), p256, []SignatureScheme{p256}, false},
		{"bad signature", leaf, func() []byte {
			b := makeDelegatedCredential(leaf, leafKey, key, pss, p256, time.Hour)
			b[len(b)-1] ^= 1
			return b
		}(), p256, []SignatureScheme{p256}, false},
		{"signed with an unoffered algorithm", leaf, makeDelegatedCredential(leaf, leafKey, key, PSSWithSHA384, p256, time.Hour), p256, []SignatureScheme{p256}, false},
	} {
		dc, err := uParseDelegatedCredential(tc.dc)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		err = uVerifyDelegatedCredential(dc, tc.leaf, time.Now(), tc.cvAlg, tc.offered, sigalgs)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

// dcCertificateMsg is a raw TLS 1.3 Certificate whose entry at index at
// carries a delegated_credential extension.
func dcCertificateMsg(leaf []byte, at int, dc []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for i := range 2 {
				b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(leaf) })
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					if i == at {
						addExt(b, uExtensionDelegatedCredentials, func(b *cryptobyte.Builder) { b.AddBytes(dc) })
					}
				})
			}
		})
	})
	return b.BytesOrPanic()
}

func TestDelegatedCredentialUnoffered(t *testing.T) {
	leaf, leafKey := makeDCLeaf(t, true)
	dc := makeDelegatedCredential(leaf, leafKey, dcKey(t), PSSWithSHA256, ECDSAWithP256AndSHA256, time.Hour)
	offer := &DelegatedCredentialsExtension{Schemes: []stdtls.SignatureScheme{stdtls.ECDSAWithP256AndSHA256}}
	for _, tc := range []struct {
		name    string
		offered bool
		at      int
		alert   bool
		kept    bool
	}{
		{"unoffered", false, 0, true, false},
		{"offered", true, 0, false, true},
		{"on the second entry", false, 1, false, false},
	} {
		client, server := net.Pipe()
		go io.Copy(io.Discard, server)
		rc := &uRecordingConn{Conn: client}
		spec := handshakeSpec(t, VersionTLS13)
		if tc.offered {
			spec.Extensions = append([]Extension{offer}, spec.Extensions...)
		}
		c := UClient(rc, &Config{ServerName: "peer.test"}, spec)
		c.vers = VersionTLS13
		c.uServerCertificate(dcCertificateMsg(leaf.Raw, tc.at, dc))
		out := rc.written()
		if tc.alert != (len(out) == 7 && alert(out[6]) == alertUnsupportedExtension) {
			t.Errorf("%s: wrote %x", tc.name, out)
		}
		if !tc.alert && len(out) != 0 {
			t.Errorf("%s: wrote %x", tc.name, out)
		}
		if (c.u.dc != nil) != tc.kept {
			t.Errorf("%s: kept credential %v", tc.name, c.u.dc != nil)
		}
		client.Close()
		server.Close()
	}
}
