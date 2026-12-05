package tls

// Server signature schemes, key types and certificates that OpenSSL
// and SunJSSE accept and crypto/tls does not.

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"

	"github.com/cloudflare/circl/sign/ed448"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const (
	signatureEd448     uint8 = 250
	signatureBrainpool uint8 = 251

	pkcs1WithSHA224         SignatureScheme = 0x0301
	ecdsaWithSHA224         SignatureScheme = 0x0303
	ed448Scheme             SignatureScheme = 0x0808
	pssPSSWithSHA256        SignatureScheme = 0x0809
	pssPSSWithSHA384        SignatureScheme = 0x080a
	pssPSSWithSHA512        SignatureScheme = 0x080b
	brainpoolP256WithSHA256 SignatureScheme = 0x081a
	brainpoolP384WithSHA384 SignatureScheme = 0x081b
	brainpoolP512WithSHA512 SignatureScheme = 0x081c
)

var _ = sha256.New224 // registers crypto.SHA224

func uTypeAndHashFromSignatureScheme(s SignatureScheme) (uint8, crypto.Hash, bool) {
	switch s {
	case pkcs1WithSHA224:
		return signaturePKCS1v15, crypto.SHA224, true
	case ecdsaWithSHA224:
		return signatureECDSA, crypto.SHA224, true
	case pssPSSWithSHA256:
		return signatureRSAPSS, crypto.SHA256, true
	case pssPSSWithSHA384:
		return signatureRSAPSS, crypto.SHA384, true
	case pssPSSWithSHA512:
		return signatureRSAPSS, crypto.SHA512, true
	case ed448Scheme:
		return signatureEd448, directSigning, true
	case brainpoolP256WithSHA256:
		return signatureBrainpool, crypto.SHA256, true
	case brainpoolP384WithSHA384:
		return signatureBrainpool, crypto.SHA384, true
	case brainpoolP512WithSHA512:
		return signatureBrainpool, crypto.SHA512, true
	}
	return 0, 0, false
}

var extraTLS13Schemes = []SignatureScheme{
	ed448Scheme, pssPSSWithSHA256, pssPSSWithSHA384, pssPSSWithSHA512,
	brainpoolP256WithSHA256, brainpoolP384WithSHA384, brainpoolP512WithSHA512,
}

// tls13ServerSignatureSchemes is what a TLS 1.3 server may sign with: the
// offered schemes that crypto/tls or we can verify.
func tls13ServerSignatureSchemes(vers uint16, offered []SignatureScheme) []SignatureScheme {
	known := append(supportedSignatureAlgorithms(vers, vers), extraTLS13Schemes...)
	var algs []SignatureScheme
	for _, s := range known {
		if slices.Contains(offered, s) {
			algs = append(algs, s)
		}
	}
	return algs
}

// rsaPSSPublicKey is an id-RSASSA-PSS key (RFC 4055).
type rsaPSSPublicKey struct {
	*rsa.PublicKey
	hash    crypto.Hash // 0: unrestricted
	minSalt int
}

func (k rsaPSSPublicKey) allows(hash crypto.Hash) bool {
	return (k.hash == 0 || k.hash == hash) && k.minSalt <= hash.Size() &&
		k.Size() >= 2*hash.Size()+2
}

// uSchemeMatchesKey reports whether a TLS 1.2 signature scheme fits the key.
func uSchemeMatchesKey(alg SignatureScheme, pub crypto.PublicKey) bool {
	switch alg {
	case brainpoolP256WithSHA256, brainpoolP384WithSHA384, brainpoolP512WithSHA512:
		return false
	}
	_, isPSSKey := pub.(rsaPSSPublicKey)
	switch alg {
	case pssPSSWithSHA256, pssPSSWithSHA384, pssPSSWithSHA512:
		return isPSSKey && slices.Contains(signatureSchemesForPublicKey(VersionTLS12, pub), alg)
	case PSSWithSHA256, PSSWithSHA384, PSSWithSHA512:
		return !isPSSKey
	}
	return true
}

type brainpoolPublicKey struct {
	curve *bpCurve
	x, y  *big.Int
}

func uSignatureSchemesForPublicKey(version uint16, pub crypto.PublicKey) ([]SignatureScheme, bool) {
	switch pub := pub.(type) {
	case rsaPSSPublicKey:
		var s []SignatureScheme
		for _, c := range []struct {
			scheme SignatureScheme
			hash   crypto.Hash
		}{{pssPSSWithSHA256, crypto.SHA256}, {pssPSSWithSHA384, crypto.SHA384}, {pssPSSWithSHA512, crypto.SHA512}} {
			if pub.allows(c.hash) {
				s = append(s, c.scheme)
			}
		}
		return s, true
	case ed448.PublicKey:
		return []SignatureScheme{ed448Scheme}, true
	case *brainpoolPublicKey:
		if version < VersionTLS13 {
			return []SignatureScheme{ECDSAWithP256AndSHA256, ECDSAWithP384AndSHA384,
				ECDSAWithP521AndSHA512, ecdsaWithSHA224, ECDSAWithSHA1}, true
		}
		return []SignatureScheme{pub.curve.scheme}, true
	}
	return nil, false
}

// uVerifyHandshakeSignature handles the extra key types.
func uVerifyHandshakeSignature(sigType uint8, pubkey crypto.PublicKey, hashFunc crypto.Hash, signed, sig []byte) (bool, error) {
	switch pub := pubkey.(type) {
	case rsaPSSPublicKey:
		if sigType != signatureRSAPSS {
			return true, fmt.Errorf("RSA-PSS key used with signature type %d", sigType)
		}
		if !pub.allows(hashFunc) {
			return true, fmt.Errorf("RSA-PSS key is restricted to %v (minimum salt %d)", pub.hash, pub.minSalt)
		}
		return true, rsa.VerifyPSS(pub.PublicKey, hashFunc, signed, sig,
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case ed448.PublicKey:
		if sigType != signatureEd448 {
			return true, fmt.Errorf("Ed448 key used with signature type %d", sigType)
		}
		if !ed448.Verify(pub, signed, sig, "") {
			return true, errors.New("Ed448 verification failure")
		}
		return true, nil
	case *brainpoolPublicKey:
		if sigType != signatureBrainpool && sigType != signatureECDSA {
			return true, fmt.Errorf("brainpool key used with signature type %d", sigType)
		}
		if !pub.curve.verifyASN1(pub.x, pub.y, signed, sig) {
			return true, errors.New("ECDSA (brainpool) verification failure")
		}
		return true, nil
	}
	if sigType == signatureEd448 || sigType == signatureBrainpool {
		return true, fmt.Errorf("signature type %d needs a matching key, got %T", sigType, pubkey)
	}
	return false, nil
}

// Brainpool curves have a != -3, which crypto/elliptic can't do. Only used
// to verify, so math/big is fine.

type bpCurve struct {
	name      string
	oid       asn1.ObjectIdentifier
	scheme    SignatureScheme
	p, a, b   *big.Int
	gx, gy, n *big.Int
	size      int
}

var (
	bpOnce   sync.Once
	bpCurves []*bpCurve
)

func brainpoolCurves() []*bpCurve {
	bpOnce.Do(func() {
		defs := []struct {
			name   string
			oid    asn1.ObjectIdentifier
			scheme SignatureScheme
		}{
			{"brainpoolP256r1", asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}, brainpoolP256WithSHA256},
			{"brainpoolP384r1", asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}, brainpoolP384WithSHA384},
			{"brainpoolP512r1", asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 13}, brainpoolP512WithSHA512},
		}
		for _, d := range defs {
			h := brainpoolParamsHex[d.name]
			v := make([]*big.Int, 6)
			for i := range v {
				v[i], _ = new(big.Int).SetString(h[i], 16)
			}
			bpCurves = append(bpCurves, &bpCurve{name: d.name, oid: d.oid, scheme: d.scheme,
				p: v[0], a: v[1], b: v[2], gx: v[3], gy: v[4], n: v[5], size: (v[0].BitLen() + 7) / 8})
		}
	})
	return bpCurves
}

func brainpoolByOID(oid asn1.ObjectIdentifier) *bpCurve {
	for _, c := range brainpoolCurves() {
		if c.oid.Equal(oid) {
			return c
		}
	}
	return nil
}

func (c *bpCurve) onCurve(x, y *big.Int) bool {
	if x.Sign() < 0 || x.Cmp(c.p) >= 0 || y.Sign() < 0 || y.Cmp(c.p) >= 0 {
		return false
	}
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, c.p)
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, new(big.Int).Mul(c.a, x))
	rhs.Add(rhs, c.b)
	rhs.Mod(rhs, c.p)
	return lhs.Cmp(rhs) == 0
}

// add returns P+Q in affine coordinates; nil is the point at infinity.
func (c *bpCurve) add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	if x1 == nil {
		return x2, y2
	}
	if x2 == nil {
		return x1, y1
	}
	p := c.p
	var lambda *big.Int
	if x1.Cmp(x2) == 0 {
		if new(big.Int).Add(y1, y2).Mod(new(big.Int).Add(y1, y2), p).Sign() == 0 {
			return nil, nil
		}
		// (3x^2 + a) / 2y
		num := new(big.Int).Mul(x1, x1)
		num.Mul(num, big.NewInt(3))
		num.Add(num, c.a)
		den := new(big.Int).Lsh(y1, 1)
		den.ModInverse(den.Mod(den, p), p)
		lambda = num.Mul(num, den)
	} else {
		num := new(big.Int).Sub(y2, y1)
		den := new(big.Int).Sub(x2, x1)
		den.ModInverse(den.Mod(den, p), p)
		lambda = num.Mul(num, den)
	}
	lambda.Mod(lambda, p)
	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, x1)
	x3.Sub(x3, x2)
	x3.Mod(x3, p)
	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, y1)
	y3.Mod(y3, p)
	return x3, y3
}

func (c *bpCurve) scalarMult(x, y, k *big.Int) (*big.Int, *big.Int) {
	var rx, ry *big.Int
	for i := k.BitLen() - 1; i >= 0; i-- {
		rx, ry = c.add(rx, ry, rx, ry)
		if k.Bit(i) == 1 {
			rx, ry = c.add(rx, ry, x, y)
		}
	}
	return rx, ry
}

func (c *bpCurve) verifyASN1(qx, qy *big.Int, digest, sig []byte) bool {
	var r, s = new(big.Int), new(big.Int)
	in := cryptobyte.String(sig)
	var inner cryptobyte.String
	if !in.ReadASN1(&inner, cbasn1.SEQUENCE) || !in.Empty() ||
		!inner.ReadASN1Integer(r) || !inner.ReadASN1Integer(s) || !inner.Empty() {
		return false
	}
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(c.n) >= 0 || s.Cmp(c.n) >= 0 {
		return false
	}
	e := new(big.Int).SetBytes(digest)
	if excess := len(digest)*8 - c.n.BitLen(); excess > 0 {
		e.Rsh(e, uint(excess))
	}
	w := new(big.Int).ModInverse(s, c.n)
	u1 := new(big.Int).Mul(e, w)
	u1.Mod(u1, c.n)
	u2 := new(big.Int).Mul(r, w)
	u2.Mod(u2, c.n)
	x1, y1 := c.scalarMult(c.gx, c.gy, u1)
	x2, y2 := c.scalarMult(qx, qy, u2)
	x, _ := c.add(x1, y1, x2, y2)
	if x == nil {
		return false
	}
	return x.Mod(x, c.n).Cmp(r) == 0
}

var (
	oidPublicKeyRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidPublicKeyEd448  = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidPublicKeyECDSA  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

// parseExtraPublicKey parses the key types crypto/x509 leaves nil or rejects.
func parseExtraPublicKey(spki []byte) (crypto.PublicKey, error) {
	in := cryptobyte.String(spki)
	var outer, algID, params cryptobyte.String
	var alg asn1.ObjectIdentifier
	var key asn1.BitString
	if !in.ReadASN1(&outer, cbasn1.SEQUENCE) ||
		!outer.ReadASN1(&algID, cbasn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&alg) {
		return nil, errors.New("malformed SubjectPublicKeyInfo")
	}
	params = algID
	if !outer.ReadASN1BitString(&key) || key.BitLength%8 != 0 {
		return nil, errors.New("malformed SubjectPublicKeyInfo key")
	}
	switch {
	case alg.Equal(oidPublicKeyRSAPSS):
		hash, minSalt, err := parseRSAPSSParams(params)
		if err != nil {
			return nil, err
		}
		pub, err := x509.ParsePKCS1PublicKey(key.Bytes)
		if err != nil {
			return nil, err
		}
		return rsaPSSPublicKey{PublicKey: pub, hash: hash, minSalt: minSalt}, nil
	case alg.Equal(oidPublicKeyEd448):
		if len(key.Bytes) != ed448.PublicKeySize {
			return nil, errors.New("bad Ed448 public key length")
		}
		return ed448.PublicKey(slices.Clone(key.Bytes)), nil
	case alg.Equal(oidPublicKeyECDSA):
		var curveOID asn1.ObjectIdentifier
		if !params.ReadASN1ObjectIdentifier(&curveOID) {
			return nil, errors.New("explicit EC parameters are not supported")
		}
		c := brainpoolByOID(curveOID)
		if c == nil {
			return nil, fmt.Errorf("unsupported elliptic curve %v", curveOID)
		}
		b := key.Bytes
		if len(b) != 1+2*c.size || b[0] != 4 {
			return nil, errors.New("brainpool key is not an uncompressed point")
		}
		x := new(big.Int).SetBytes(b[1 : 1+c.size])
		y := new(big.Int).SetBytes(b[1+c.size:])
		if !c.onCurve(x, y) {
			return nil, errors.New("brainpool key is not on the curve")
		}
		return &brainpoolPublicKey{curve: c, x: x, y: y}, nil
	}
	return nil, fmt.Errorf("unsupported public key algorithm %v", alg)
}

var (
	oidMGF1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidHashes = []struct {
		oid  asn1.ObjectIdentifier
		hash crypto.Hash
	}{
		{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, crypto.SHA1},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}, crypto.SHA224},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, crypto.SHA256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, crypto.SHA384},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, crypto.SHA512},
	}
)

func parseHashAlgorithm(s *cryptobyte.String) (crypto.Hash, bool) {
	var algID cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !s.ReadASN1(&algID, cbasn1.SEQUENCE) || !algID.ReadASN1ObjectIdentifier(&oid) {
		return 0, false
	}
	if !algID.Empty() && (!algID.SkipASN1(cbasn1.NULL) || !algID.Empty()) {
		return 0, false
	}
	for _, h := range oidHashes {
		if h.oid.Equal(oid) {
			return h.hash, true
		}
	}
	return 0, false
}

// parseRSAPSSParams reads RSASSA-PSS-params (RFC 4055, Section 3.1); none
// means unrestricted.
func parseRSAPSSParams(params cryptobyte.String) (hash crypto.Hash, minSalt int, err error) {
	if params.Empty() {
		return 0, 0, nil
	}
	bad := errors.New("malformed RSASSA-PSS parameters")
	var seq cryptobyte.String
	if !params.ReadASN1(&seq, cbasn1.SEQUENCE) || !params.Empty() {
		return 0, 0, bad
	}
	hash, mgfHash, minSalt := crypto.SHA1, crypto.SHA1, 20
	var field cryptobyte.String
	var present bool
	ctx := func(n int) cbasn1.Tag { return cbasn1.Tag(n).ContextSpecific().Constructed() }
	if !seq.ReadOptionalASN1(&field, &present, ctx(0)) {
		return 0, 0, bad
	}
	if present {
		var ok bool
		if hash, ok = parseHashAlgorithm(&field); !ok || !field.Empty() {
			return 0, 0, bad
		}
	}
	if !seq.ReadOptionalASN1(&field, &present, ctx(1)) {
		return 0, 0, bad
	}
	if present {
		var mgf cryptobyte.String
		var oid asn1.ObjectIdentifier
		var ok bool
		if !field.ReadASN1(&mgf, cbasn1.SEQUENCE) || !field.Empty() ||
			!mgf.ReadASN1ObjectIdentifier(&oid) || !oid.Equal(oidMGF1) {
			return 0, 0, bad
		}
		if mgfHash, ok = parseHashAlgorithm(&mgf); !ok || !mgf.Empty() {
			return 0, 0, bad
		}
	}
	if !seq.ReadOptionalASN1(&field, &present, ctx(2)) {
		return 0, 0, bad
	}
	if present {
		var n int64
		if !field.ReadASN1Int64WithTag(&n, cbasn1.INTEGER) || !field.Empty() || n < 0 || n > 1<<16 {
			return 0, 0, bad
		}
		minSalt = int(n)
	}
	if !seq.ReadOptionalASN1(&field, &present, ctx(3)) {
		return 0, 0, bad
	}
	if present {
		var n int64
		if !field.ReadASN1Int64WithTag(&n, cbasn1.INTEGER) || !field.Empty() || n != 1 {
			return 0, 0, bad
		}
	}
	if !seq.Empty() {
		return 0, 0, bad
	}
	if mgfHash != hash {
		return 0, 0, errors.New("RSASSA-PSS key with a different MGF1 hash")
	}
	return hash, minSalt, nil
}

// placeholderSPKI is a P-256 key (the generator) that stands in for keys
// crypto/x509 can't parse.
var placeholderSPKI = []byte{
	0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
	0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
	0x04,
	0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
	0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
	0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
	0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
}

// parseCertificateLenient parses a certificate with a negative serial or a
// key crypto/x509 rejects, keeping the original RawTBSCertificate so chain
// verification still checks the real certificate.
func parseCertificateLenient(der []byte) (*x509.Certificate, error) {
	in := cryptobyte.String(der)
	var certSeq, tbs, rest cryptobyte.String
	if !in.ReadASN1(&certSeq, cbasn1.SEQUENCE) || !in.Empty() {
		return nil, errors.New("malformed certificate")
	}
	var tbsElem cryptobyte.String
	if !certSeq.ReadASN1Element(&tbsElem, cbasn1.SEQUENCE) {
		return nil, errors.New("malformed tbsCertificate")
	}
	rest = certSeq
	tbsCopy := tbsElem
	if !tbsCopy.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, errors.New("malformed tbsCertificate")
	}

	var elems [][]byte
	var serial = new(big.Int)
	var spki []byte
	for i := 0; !tbs.Empty(); i++ {
		var e cryptobyte.String
		var tag cbasn1.Tag
		if !tbs.ReadAnyASN1Element(&e, &tag) {
			return nil, errors.New("malformed tbsCertificate field")
		}
		elems = append(elems, e)
		_ = tag
	}
	// version [0] is optional; the serial follows it.
	idx := 0
	if len(elems) > 0 && elems[0][0] == 0xa0 {
		idx = 1
	}
	if len(elems) < idx+6 {
		return nil, errors.New("short tbsCertificate")
	}
	serialElem := cryptobyte.String(elems[idx])
	if !serialElem.ReadASN1Integer(serial) {
		return nil, errors.New("malformed serial number")
	}
	spki = elems[idx+5]

	patched := slices.Clone(elems)
	if serial.Sign() < 0 {
		patched[idx] = []byte{0x02, 0x01, 0x01}
	}
	extraKey, keyErr := parseExtraPublicKey(spki)
	if keyErr == nil {
		if _, isEC := extraKey.(*brainpoolPublicKey); isEC {
			patched[idx+5] = placeholderSPKI
		}
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, e := range patched {
				b.AddBytes(e)
			}
		})
		b.AddBytes(rest)
	})
	patchedDER, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(patchedDER)
	if err != nil {
		return nil, err
	}
	cert.Raw = slices.Clone(der)
	cert.RawTBSCertificate = slices.Clone([]byte(tbsElem))
	cert.RawSubjectPublicKeyInfo = slices.Clone(spki)
	cert.SerialNumber = serial
	if keyErr == nil {
		cert.PublicKey = extraKey
	}
	return cert, nil
}

type uEd448PublicKey = ed448.PublicKey

// uNewCert parses a server certificate. With a spec it falls back to a
// lenient parse and to key types crypto/x509 doesn't know.
func (c *Conn) uNewCert(der []byte) (*x509.Certificate, error) {
	cert, err := globalCertCache.newCert(der)
	if c.u == nil {
		return cert, err
	}
	if err != nil {
		return parseCertificateLenient(der)
	}
	if cert.PublicKey == nil {
		if pub, perr := parseExtraPublicKey(cert.RawSubjectPublicKeyInfo); perr == nil {
			c := *cert // the cache's copy is shared
			c.PublicKey = pub
			cert = &c
		}
	}
	return cert, nil
}

// uRSABits returns the modulus size of an RSA or RSA-PSS key.
func uRSABits(cert *x509.Certificate) (int, bool) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen(), true
	case rsaPSSPublicKey:
		return pub.N.BitLen(), true
	}
	return 0, false
}

// uVerifyServerKeyExchangeSignature is ecdheKeyAgreement's signature check,
// shared by the key exchanges crypto/tls doesn't implement.
func uVerifyServerKeyExchangeSignature(version uint16, isRSA bool, alg SignatureScheme, clientHello *clientHelloMsg, serverHello *serverHelloMsg, cert *x509.Certificate, params, sig []byte) error {
	if version >= VersionTLS12 {
		if !isSupportedSignatureAlgorithm(alg, clientHello.supportedSignatureAlgorithms) || !uSchemeMatchesKey(alg, cert.PublicKey) {
			return errors.New("tls: certificate used with invalid signature algorithm")
		}
		sigType, sigHash, err := typeAndHashFromSignatureScheme(alg)
		if err != nil {
			return err
		}
		if sigHash == crypto.SHA1 {
			tlssha1.Value() // ensure godebug is initialized
			tlssha1.IncNonDefault()
		}
		if (sigType == signaturePKCS1v15 || sigType == signatureRSAPSS) != isRSA {
			return errServerKeyExchange
		}
		signed := slices.Concat(clientHello.random, serverHello.random, params)
		if err := verifyHandshakeSignature(sigType, cert.PublicKey, sigHash, signed, sig); err != nil {
			return errors.New("tls: invalid signature by the server certificate: " + err.Error())
		}
		return nil
	}
	sigType, sigHash, err := legacyTypeAndHashFromPublicKey(cert.PublicKey)
	if err != nil {
		return err
	}
	if (sigType == signaturePKCS1v15) != isRSA {
		return errServerKeyExchange
	}
	signed := hashForServerKeyExchange(sigType, clientHello.random, serverHello.random, params)
	if err := verifyLegacyHandshakeSignature(sigType, cert.PublicKey, sigHash, signed, sig); err != nil {
		return errors.New("tls: invalid signature by the server certificate: " + err.Error())
	}
	return nil
}
