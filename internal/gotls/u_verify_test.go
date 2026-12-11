package tls

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// uTestPKI is a CA and the leaf certificates it issues.
type uTestPKI struct {
	ca    *x509.Certificate
	key   *ecdsa.PrivateKey
	roots *x509.CertPool
}

func newTestPKI(t *testing.T) *uTestPKI {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &uTestPKI{ca: ca, key: key, roots: roots}
}

// leaf issues a certificate for name valid from notBefore to notAfter.
func (p *uTestPKI) leaf(t *testing.T, name string, notBefore, notAfter time.Time) Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: notBefore, NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	return Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// uClientRecord is a record the client sent after its ClientHello.
type uClientRecord struct {
	outer, inner recordType // inner is the TLS 1.3 content type, or outer
	content      []byte     // the plaintext, nil under TLS 1.2 keys
	padding      int        // TLS 1.3 padding
	encrypted    bool
}

// uRun is a client of stack against a Go server presenting cert.
type uRun struct {
	t      *testing.T
	c      *Conn
	rc     *uRecordingConn
	keyLog bytes.Buffer
	server chan error
}

func newRun(t *testing.T, stack Stack, version uint16, cert Certificate, client *Config) *uRun {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cconn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sconn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cconn.Close(); sconn.Close() })
	r := &uRun{t: t, rc: &uRecordingConn{Conn: cconn}, server: make(chan error, 1)}
	client.KeyLogWriter = &r.keyLog
	client.DynamicRecordSizingDisabled = true
	r.c = UClientWithStack(r.rc, client, handshakeSpec(t, version), stack)
	s := Server(sconn, &Config{Certificates: []Certificate{cert}, MaxVersion: version,
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
	go func() {
		err := s.Handshake()
		r.server <- err
		if err == nil {
			io.Copy(io.Discard, s)
		}
		sconn.Close()
	}()
	return r
}

// records parses what the client wrote after its ClientHello, decrypting
// TLS 1.3 records with the client's key log.
func (r *uRun) records() []uClientRecord {
	t := r.t
	secrets := map[string][]byte{}
	sc := bufio.NewScanner(bytes.NewReader(r.keyLog.Bytes()))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 {
			secrets[f[0]], _ = hex.DecodeString(f[2])
		}
	}
	suite := cipherSuiteTLS13ByID(r.c.cipherSuite)
	var hc *halfConn
	keys := func(label string) {
		hc = &halfConn{version: VersionTLS13}
		hc.setTrafficSecret(suite, QUICEncryptionLevelApplication, secrets[label])
	}
	if r.c.vers == VersionTLS13 {
		keys("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
	}
	var out []uClientRecord
	var ccs bool // a TLS 1.2 ChangeCipherSpec went before
	b := r.rc.written()
	for first := true; len(b) > 0; first = false {
		if len(b) < recordHeaderLen {
			t.Fatalf("a partial record header %x", b)
		}
		n := int(b[3])<<8 | int(b[4])
		rec := bytes.Clone(b[:recordHeaderLen+n])
		b = b[recordHeaderLen+n:]
		if first {
			continue
		}
		cr := uClientRecord{outer: recordType(rec[0]), inner: recordType(rec[0]), content: rec[recordHeaderLen:]}
		switch {
		case r.c.vers == VersionTLS13 && cr.outer == recordTypeApplicationData:
			plain, typ, err := hc.decrypt(rec)
			if err != nil {
				t.Fatalf("decrypting a %d-byte record: %v", n, err)
			}
			cr.inner, cr.content, cr.encrypted = typ, plain, true
			cr.padding = n - len(plain) - 1 - hc.cipher.(aead).Overhead()
			if typ == recordTypeHandshake && plain[0] == typeFinished {
				keys("CLIENT_TRAFFIC_SECRET_0")
			}
		case r.c.vers == VersionTLS12 && ccs:
			cr.encrypted, cr.content = true, nil
		case cr.outer == recordTypeChangeCipherSpec:
			ccs = true
		}
		out = append(out, cr)
	}
	return out
}

// uAlerts returns the descriptions of the alerts in recs.
func uAlerts(recs []uClientRecord) []alert {
	var out []alert
	for _, r := range recs {
		if r.inner == recordTypeAlert && len(r.content) == 2 {
			out = append(out, alert(r.content[1]))
		}
	}
	return out
}

func TestCertificateFailureAlerts(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	good := pki.leaf(t, "peer.test", now.Add(-time.Hour), now.Add(time.Hour))
	expired := pki.leaf(t, "peer.test", now.Add(-2*time.Hour), now.Add(-time.Hour))
	notYet := pki.leaf(t, "peer.test", now.Add(time.Hour), now.Add(2*time.Hour))
	other := newTestPKI(t).roots
	failures := []struct {
		name  string
		cert  Certificate
		roots *x509.CertPool
		sni   string
	}{
		{"unknown CA", good, other, "peer.test"},
		{"unknown CA and name", good, other, "elsewhere.test"},
		{"expired", expired, pki.roots, "peer.test"},
		{"expired, unknown CA", expired, other, "peer.test"},
		{"expired and name", expired, pki.roots, "elsewhere.test"},
		{"not yet valid", notYet, pki.roots, "peer.test"},
		{"name", good, pki.roots, "elsewhere.test"},
	}
	// want holds each stack's alert per failure, in failures' order, as
	// Python and OkHttp sent them; -1 is not asserted: OkHttp checks the name
	// after the handshake. TLS 1.3 alerts are encrypted except OpenSSL's, sent
	// before its handshake keys.
	for _, st := range []struct {
		name      string
		stack     Stack
		want      []int
		clear13   bool
		padding13 int
	}{
		{"Go", Stack{}, []int{42, 42, 42, 42, 42, 42, 42}, false, 0},
		{"OpenSSL3", OpenSSL3(), []int{48, 48, 45, 48, 42, 42, 42}, true, 0},
		{"SunJSSE25", SunJSSE25(), []int{46, 46, 45, 46, -1, 42, -1}, false, 16},
	} {
		for _, version := range []uint16{VersionTLS12, VersionTLS13} {
			for i, f := range failures {
				if st.want[i] < 0 {
					continue
				}
				r := newRun(t, st.stack, version, f.cert, &Config{ServerName: f.sni, RootCAs: f.roots})
				err := r.c.Handshake()
				var cve *CertificateVerificationError
				if !errors.As(err, &cve) {
					t.Fatalf("%s %x %s: handshake error %v", st.name, version, f.name, err)
				}
				r.c.Close()
				<-r.server
				recs := r.records()
				got := uAlerts(recs)
				if len(got) != 1 || int(got[0]) != st.want[i] {
					t.Errorf("%s %x %s: alerts %v, want [%d]", st.name, version, f.name, got, st.want[i])
					continue
				}
				last := recs[len(recs)-1]
				if wantEnc := version == VersionTLS13 && !st.clear13; last.encrypted != wantEnc {
					t.Errorf("%s %x %s: alert encrypted %v, want %v", st.name, version, f.name, last.encrypted, wantEnc)
				}
				if version == VersionTLS13 && last.encrypted && last.padding != st.padding13 {
					t.Errorf("%s %s: alert padded with %d bytes, want %d", st.name, f.name, last.padding, st.padding13)
				}
			}
		}
	}
}

// TestVerifyAfterHandshake: .NET finishes the handshake, then fails it on
// the certificate with no alert and no close_notify.
func TestVerifyAfterHandshake(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	stack := OpenSSL3()
	stack.VerifyAfterHandshake = true
	// The client's records after its ClientHello: the TLS 1.2 ClientKeyExchange,
	// ChangeCipherSpec and Finished; the TLS 1.3 ChangeCipherSpec and Finished.
	want := map[uint16][]recordType{
		VersionTLS12: {recordTypeHandshake, recordTypeChangeCipherSpec, recordTypeHandshake},
		VersionTLS13: {recordTypeChangeCipherSpec, recordTypeHandshake},
	}
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		for _, roots := range []*x509.CertPool{newTestPKI(t).roots, pki.roots} {
			for _, sni := range []string{"peer.test", "elsewhere.test"} {
				trusted := roots == pki.roots && sni == "peer.test"
				r := newRun(t, stack, version, cert, &Config{ServerName: sni, RootCAs: roots})
				err := r.c.Handshake()
				if serr := <-r.server; serr != nil {
					t.Fatalf("%x %s: the server failed: %v", version, sni, serr)
				}
				if trusted {
					if err != nil {
						t.Fatalf("%x: a trusted chain failed: %v", version, err)
					}
					continue
				}
				var cve *CertificateVerificationError
				if !errors.As(err, &cve) {
					t.Fatalf("%x %s: handshake error %v, want a CertificateVerificationError", version, sni, err)
				}
				if _, werr := r.c.Write([]byte("x")); werr != err {
					t.Errorf("%x: Write after the failure: %v", version, werr)
				}
				if _, rerr := r.c.Read(make([]byte, 1)); rerr != err {
					t.Errorf("%x: Read after the failure: %v", version, rerr)
				}
				r.c.Close()
				var types []recordType
				for _, rec := range r.records() {
					types = append(types, rec.inner)
				}
				if !slices.Equal(types, want[version]) {
					t.Errorf("%x %s: client records %v, want %v", version, sni, types, want[version])
				}
			}
		}
	}
}

// TestVerifyAfterHandshakeCallbacks: the callbacks run after the handshake,
// in Go's order, only when the chain verifies, and their errors send no alert.
func TestVerifyAfterHandshakeCallbacks(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	stack := OpenSSL3()
	stack.VerifyAfterHandshake = true
	errCallback := errors.New("callback refused")
	for _, tc := range []struct {
		name     string
		insecure bool
		roots    *x509.CertPool
		want     string // the callbacks that run, in order
		wantErr  error
	}{
		{"untrusted", false, newTestPKI(t).roots, "", nil},
		{"trusted", false, pki.roots, "peer,connection", errCallback},
		{"InsecureSkipVerify", true, newTestPKI(t).roots, "peer,connection", errCallback},
	} {
		for _, version := range []uint16{VersionTLS12, VersionTLS13} {
			var ran []string
			var chains int
			cfg := &Config{ServerName: "peer.test", RootCAs: tc.roots, InsecureSkipVerify: tc.insecure,
				VerifyPeerCertificate: func(raw [][]byte, verified [][]*x509.Certificate) error {
					ran = append(ran, "peer")
					chains = len(verified)
					return nil
				},
				VerifyConnection: func(cs ConnectionState) error {
					ran = append(ran, "connection")
					return errCallback
				},
			}
			r := newRun(t, stack, version, cert, cfg)
			err := r.c.Handshake()
			<-r.server
			if got := strings.Join(ran, ","); got != tc.want {
				t.Errorf("%s %x: callbacks %q, want %q", tc.name, version, got, tc.want)
			}
			if tc.wantErr != nil && err != tc.wantErr {
				t.Errorf("%s %x: handshake error %v, want %v", tc.name, version, err, tc.wantErr)
			}
			if wantChains := map[bool]int{true: 0, false: 1}[tc.insecure]; tc.want != "" && chains != wantChains {
				t.Errorf("%s %x: VerifyPeerCertificate saw %d chains, want %d", tc.name, version, chains, wantChains)
			}
			r.c.Close()
			if a := uAlerts(r.records()); len(a) != 0 {
				t.Errorf("%s %x: sent alerts %v", tc.name, version, a)
			}
		}
	}
}

// TestTLS13Padding: the JDK pads every record it encrypts under TLS 1.3 keys
// with 16 zero bytes and fits content, type and padding into 2^14 bytes.
func TestTLS13Padding(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	const request, large = 125, 40000
	for _, tc := range []struct {
		name    string
		stack   Stack
		padding int
	}{{"Go", Stack{}, 0}, {"SunJSSE25", SunJSSE25(), 16}} {
		r := newRun(t, tc.stack, VersionTLS13, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots})
		if err := r.c.Handshake(); err != nil {
			t.Fatal(err)
		}
		<-r.server
		if _, err := r.c.Write(make([]byte, request)); err != nil {
			t.Fatal(err)
		}
		if _, err := r.c.Write(make([]byte, large)); err != nil {
			t.Fatal(err)
		}
		r.c.Close()
		maxContent := maxPlaintext
		if tc.padding > 0 {
			maxContent -= 1 + tc.padding
		}
		var sizes []int
		for _, rec := range r.records() {
			if !rec.encrypted {
				continue
			}
			if rec.padding != tc.padding {
				t.Errorf("%s: a %v record padded with %d bytes, want %d", tc.name, rec.inner, rec.padding, tc.padding)
			}
			if rec.inner == recordTypeApplicationData {
				sizes = append(sizes, len(rec.content))
			}
		}
		want := []int{request, maxContent, maxContent, large - 2*maxContent}
		if !slices.Equal(sizes, want) {
			t.Errorf("%s: application data records of %v bytes, want %v", tc.name, sizes, want)
		}
	}
}
