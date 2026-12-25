package tls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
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
	s      *Conn
	rc     *uRecordingConn
	keyLog bytes.Buffer
	server chan error
	gone   chan struct{} // closed once the server has read all the client sent
	// in12 is the server's TLS 1.2 read cipher once its handshake is done,
	// to decrypt what the client wrote.
	in12 any
}

func newRun(t *testing.T, stack Stack, version uint16, cert Certificate, client *Config) *uRun {
	return newCutRun(t, stack, version, cert, client, nil)
}

// newCutRun is newRun with the server's records dropped from the first one
// cut reports on, given its index among those the server wrote.
func newCutRun(t *testing.T, stack Stack, version uint16, cert Certificate, client *Config, cut func(i int, rec []byte) bool) *uRun {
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
	r := &uRun{t: t, rc: &uRecordingConn{Conn: cconn}, server: make(chan error, 1), gone: make(chan struct{})}
	client.KeyLogWriter = &r.keyLog
	r.c = UClientWithStack(r.rc, client, handshakeSpec(t, version), stack)
	var sc net.Conn = sconn
	if cut != nil {
		sc = &uCutConn{Conn: sconn, cut: cut}
	}
	s := Server(sc, &Config{Certificates: []Certificate{cert}, MaxVersion: version,
		CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
	r.s = s
	go func() {
		err := s.Handshake()
		if err == nil && s.vers == VersionTLS12 {
			r.in12 = s.in.cipher
		}
		r.server <- err
		if err == nil {
			io.Copy(io.Discard, s)
		}
		sconn.Close()
		close(r.gone)
	}()
	return r
}

// uCutConn drops the records written from the first one cut reports on.
type uCutConn struct {
	net.Conn
	cut     func(i int, rec []byte) bool
	n       int
	dropped bool
}

// Write takes whole records, as a Conn writes them.
func (c *uCutConn) Write(b []byte) (int, error) {
	for rest := b; len(rest) >= recordHeaderLen; c.n++ {
		rec := rest[:recordHeaderLen+(int(rest[3])<<8|int(rest[4]))]
		rest = rest[len(rec):]
		c.dropped = c.dropped || c.cut(c.n, rec)
		if c.dropped {
			continue
		}
		if _, err := c.Conn.Write(rec); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// records parses what the client wrote after its ClientHello, decrypting
// TLS 1.3 records with the client's key log and, once the server's handshake
// is done and r.server read, TLS 1.2 records with the server's keys. A
// TLS 1.2 client must have closed, or failed the server's handshake.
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
	if r.c.vers == VersionTLS12 {
		<-r.gone // the server reads with this cipher until the client closes
	}
	in12 := &halfConn{version: VersionTLS12, cipher: r.in12}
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
		case r.c.vers == VersionTLS12 && ccs && r.in12 != nil:
			plain, _, err := in12.decrypt(rec)
			if err != nil {
				t.Fatalf("decrypting a %d-byte TLS 1.2 record: %v", n, err)
			}
			cr.encrypted, cr.content = true, plain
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
		{"SunJSSE25", SunJSSE25(), []int{46, 46, 45, 46, 45, 42, -1}, false, 16},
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

// TestLateVerifyAll: .NET finishes the handshake, then fails it on
// the certificate with no alert and no close_notify.
func TestLateVerifyAll(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	stack := OpenSSL3()
	stack.LateVerify = LateVerifyAll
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

// TestLateVerifyAllCallbacks: the callbacks run after the handshake,
// in Go's order, only when the chain verifies, and their errors send no alert.
func TestLateVerifyAllCallbacks(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	stack := OpenSSL3()
	stack.LateVerify = LateVerifyAll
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
		r := newRun(t, tc.stack, VersionTLS13, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots,
			DynamicRecordSizingDisabled: true})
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

// uSummary names each record's inner type and, for an alert, its level and
// description as numbers.
func uSummary(recs []uClientRecord) []string {
	names := map[recordType]string{recordTypeChangeCipherSpec: "ChangeCipherSpec",
		recordTypeHandshake: "Handshake", recordTypeApplicationData: "ApplicationData"}
	var out []string
	for _, r := range recs {
		s := names[r.inner]
		if r.inner == recordTypeAlert && len(r.content) == 2 {
			s = fmt.Sprintf("alert %d %d", r.content[0], r.content[1])
		}
		out = append(out, s)
	}
	return out
}

// TestLateVerifyName: OkHttp on the JDK verifies the chain in the handshake
// without the name, so an expired certificate for another name fails there
// as expired, then checks the name after it and closes the connection as
// Close does: user_canceled and close_notify in TLS 1.3, close_notify in 1.2.
// Close sends nothing more.
func TestLateVerifyName(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	good := pki.leaf(t, "peer.test", now.Add(-time.Hour), now.Add(time.Hour))
	expired := pki.leaf(t, "peer.test", now.Add(-2*time.Hour), now.Add(-time.Hour))
	finished := map[uint16][]string{
		VersionTLS12: {"Handshake", "ChangeCipherSpec", "Handshake"},
		VersionTLS13: {"ChangeCipherSpec", "Handshake"},
	}
	closing := map[uint16][]string{
		VersionTLS12: {"alert 1 0"},               // close_notify
		VersionTLS13: {"alert 1 90", "alert 1 0"}, // user_canceled, close_notify
	}
	expiredAlert := map[uint16][]string{
		VersionTLS12: {"alert 2 45"},
		VersionTLS13: {"ChangeCipherSpec", "alert 2 45"},
	}
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		for _, tc := range []struct {
			name string
			cert Certificate
			sni  string
			want []string // the client's records after its ClientHello, then Close's
		}{
			{"trusted", good, "peer.test", append(slices.Clone(finished[version]), closing[version]...)},
			{"name", good, "elsewhere.test", append(slices.Clone(finished[version]), closing[version]...)},
			{"expired and name", expired, "elsewhere.test", expiredAlert[version]},
		} {
			r := newRun(t, SunJSSE25(), version, tc.cert, &Config{ServerName: tc.sni, RootCAs: pki.roots})
			err := r.c.Handshake()
			<-r.server
			var hostErr x509.HostnameError
			switch {
			case tc.name == "trusted" && err != nil:
				t.Fatalf("%x %s: %v", version, tc.name, err)
			case tc.name == "name" && !errors.As(err, &hostErr):
				t.Fatalf("%x %s: handshake error %v, want a HostnameError", version, tc.name, err)
			case tc.name == "expired and name" && err == nil:
				t.Fatalf("%x %s: the handshake succeeded", version, tc.name)
			}
			r.c.Close()
			got := uSummary(r.records())
			if !slices.Equal(got, tc.want) {
				t.Errorf("%x %s: client records %q, want %q", version, tc.name, got, tc.want)
			}
		}
	}
}

// TestCloseUserCanceled: the JDK's Close sends a warning user_canceled before
// close_notify under TLS 1.3 unless the server sent close_notify first; under
// TLS 1.2, and in Go, it sends close_notify alone.
func TestCloseUserCanceled(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	for _, st := range []struct {
		name         string
		stack        Stack
		userCanceled bool
	}{{"Go", Stack{}, false}, {"SunJSSE25", SunJSSE25(), true}} {
		for _, version := range []uint16{VersionTLS12, VersionTLS13} {
			for _, peerClosed := range []bool{false, true} {
				r := newRun(t, st.stack, version, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots})
				if err := r.c.Handshake(); err != nil {
					t.Fatal(err)
				}
				if err := <-r.server; err != nil {
					t.Fatal(err)
				}
				if _, err := r.c.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
					t.Fatal(err)
				}
				if peerClosed {
					if err := r.s.CloseWrite(); err != nil {
						t.Fatal(err)
					}
					if _, err := r.c.Read(make([]byte, 1)); err != io.EOF {
						t.Fatalf("Read after the server's close_notify: %v", err)
					}
				}
				if err := r.c.Close(); err != nil {
					t.Fatal(err)
				}
				recs := r.records()
				got := uSummary(recs[slices.IndexFunc(recs, func(r uClientRecord) bool {
					return r.inner == recordTypeApplicationData
				})+1:])
				want := []string{"alert 1 0"}
				if st.userCanceled && version == VersionTLS13 && !peerClosed {
					want = []string{"alert 1 90", "alert 1 0"}
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s %x, server closed first %v: Close sent %q, want %q", st.name, version, peerClosed, got, want)
				}
			}
		}
	}
}

// TestCloseInHandshake: when a JDK socket closes in its handshake, after a
// timeout or from another thread, it sends a warning user_canceled and
// close_notify at any version, in the clear before its keys change and
// encrypted after. OkHttp's cancel closes the raw socket and sends nothing, and
// so does Go in every case.
func TestCloseInHandshake(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	closing := []string{"alert 1 90", "alert 1 0"}
	const wait = 100 * time.Millisecond
	ends := []struct {
		name   string
		alerts bool
		run    func(c *Conn) error // the handshake's error
		want   func(error) bool
	}{
		{"timeout, then Close", true, func(c *Conn) error {
			c.SetDeadline(time.Now().Add(wait))
			err := c.Handshake()
			return errors.Join(err, c.Close())
		}, uIsTimeout},
		{"Close elsewhere", true, func(c *Conn) error {
			closed := make(chan error, 1)
			time.AfterFunc(wait, func() { closed <- c.Close() })
			err := c.Handshake()
			return errors.Join(err, <-closed)
		}, func(err error) bool { return errors.Is(err, net.ErrClosed) && !uIsTimeout(err) }},
		{"Close during a Write", true, func(c *Conn) error {
			closed := make(chan error, 1)
			time.AfterFunc(wait, func() { closed <- c.Close() })
			_, err := c.Write([]byte("x"))
			return errors.Join(err, <-closed)
		}, func(err error) bool { return errors.Is(err, net.ErrClosed) && !uIsTimeout(err) }},
		{"context deadline", true, func(c *Conn) error {
			ctx, cancel := context.WithTimeout(context.Background(), wait)
			defer cancel()
			return c.HandshakeContext(ctx)
		}, func(err error) bool { return err == context.DeadlineExceeded }},
		{"context cancel", false, func(c *Conn) error {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(wait, cancel)
			return c.HandshakeContext(ctx)
		}, func(err error) bool { return err == context.Canceled }},
	}
	for _, tc := range []struct {
		name    string
		version uint16
		cut     func(i int, rec []byte) bool
		sent    []string // the client's records after its ClientHello, before the close
		keys    bool     // the close's alerts are encrypted
	}{
		{"before ServerHello", VersionTLS13, func(int, []byte) bool { return true }, nil, false},
		{"after ServerHello", VersionTLS13, func(i int, _ []byte) bool { return i > 0 },
			[]string{"ChangeCipherSpec"}, true},
		{"before ServerHello", VersionTLS12, func(int, []byte) bool { return true }, nil, false},
		{"after ServerHello", VersionTLS12, func(i int, _ []byte) bool { return i > 0 }, nil, false},
		{"before the server's Finished", VersionTLS12, func(_ int, rec []byte) bool {
			return recordType(rec[0]) == recordTypeChangeCipherSpec
		}, []string{"Handshake", "ChangeCipherSpec", "Handshake"}, true},
	} {
		for _, st := range []struct {
			name  string
			stack Stack
		}{{"Go", Stack{}}, {"SunJSSE25", SunJSSE25()}} {
			for _, end := range ends {
				t.Run(fmt.Sprintf("%s/%x %s/%s", st.name, tc.version, tc.name, end.name), func(t *testing.T) {
					r := newCutRun(t, st.stack, tc.version, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots}, tc.cut)
					start := time.Now()
					if err := end.run(r.c); !end.want(err) {
						t.Fatalf("error %v (%T)", err, err)
					}
					if d := time.Since(start); d > wait+2*time.Second {
						t.Errorf("ended after %v", d)
					}
					<-r.gone // the client's socket is closed
					recs := r.records()
					want := tc.sent
					alerts := end.alerts && st.name == "SunJSSE25"
					if alerts {
						want = append(slices.Clone(tc.sent), closing...)
					}
					if got := uSummary(recs); !slices.Equal(got, want) {
						t.Fatalf("client records %q, want %q", got, want)
					}
					for _, rec := range recs[len(tc.sent):] {
						if rec.encrypted != tc.keys {
							t.Errorf("an alert encrypted %v, want %v", rec.encrypted, tc.keys)
						}
					}
					if alerts {
						// The last write is one alert record, and the one before it the same size.
						out, w := r.rc.written(), r.rc.writes
						last := out[len(out)-w[len(w)-1]:]
						if len(last) != recordHeaderLen+(int(last[3])<<8|int(last[4])) || w[len(w)-2] != len(last) {
							t.Errorf("writes of %d and %d bytes, want an alert in each", w[len(w)-2], w[len(w)-1])
						}
					}
				})
			}
		}
	}
}

// TestCloseInRenegotiation: Close while the server leaves a renegotiation
// unanswered sends close_notify alone, as the JDK does.
func TestCloseInRenegotiation(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	hello := make(chan struct{})
	after := make(chan []byte, 1) // the client's records after its second ClientHello
	go func() {
		defer close(after)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		srv := Server(raw, &Config{
			Certificates: []Certificate{cert}, MaxVersion: VersionTLS12,
		})
		if err := srv.Handshake(); err != nil {
			t.Error(err)
			return
		}
		if _, err := srv.writeHandshakeRecord(&helloRequestMsg{}, nil); err != nil {
			t.Error(err)
			return
		}
		head := make([]byte, recordHeaderLen)
		if _, err := io.ReadFull(raw, head); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.CopyN(io.Discard, raw, int64(head[3])<<8|int64(head[4]))
		close(hello)
		rest, _ := io.ReadAll(raw)
		after <- rest
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := UClientWithStack(nc, &Config{ServerName: "peer.test", RootCAs: pki.roots},
		handshakeSpec(t, VersionTLS12), SunJSSE25())
	if err := c.Handshake(); err != nil {
		nc.Close()
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case <-hello:
	case <-time.After(5 * time.Second):
		nc.Close()
		t.Fatal("no second ClientHello")
	}
	if err := c.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
	if err := <-read; !errors.Is(err, net.ErrClosed) || uIsTimeout(err) {
		t.Errorf("Read = %v, want a closed connection", err)
	}
	if got := <-after; len(got) < recordHeaderLen || recordType(got[0]) != recordTypeAlert ||
		len(got) != recordHeaderLen+(int(got[3])<<8|int(got[4])) {
		t.Errorf("client wrote %x after its ClientHello, want one alert", got)
	}
}

// uDeafConn ignores read deadlines.
type uDeafConn struct{ net.Conn }

func (uDeafConn) SetDeadline(time.Time) error     { return nil }
func (uDeafConn) SetReadDeadline(time.Time) error { return nil }

// TestCloseStuckHandshake: neither a callback that does not return nor a
// socket that ignores deadlines keeps Close from closing the socket.
func TestCloseStuckHandshake(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	closeSoon := func(t *testing.T, r *uRun) {
		t.Helper()
		closed := make(chan error, 1)
		go func() { closed <- r.c.Close() }()
		select {
		case err := <-closed:
			if err != nil {
				t.Errorf("Close: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Close blocks")
		}
		<-r.gone
	}
	t.Run("callback", func(t *testing.T) {
		entered, leave := make(chan struct{}), make(chan struct{})
		r := newRun(t, SunJSSE25(), VersionTLS13, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots,
			VerifyConnection: func(ConnectionState) error { close(entered); <-leave; return nil }})
		done := make(chan error, 1)
		go func() { done <- r.c.Handshake() }()
		<-entered
		closeSoon(t, r)
		close(leave)
		if err := <-done; err == nil {
			t.Error("the handshake succeeded on a closed socket")
		}
	})
	t.Run("read", func(t *testing.T) {
		r := newCutRun(t, SunJSSE25(), VersionTLS13, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots},
			func(int, []byte) bool { return true })
		r.c.conn = uDeafConn{r.rc}
		done := make(chan error, 1)
		go func() { done <- r.c.Handshake() }()
		time.Sleep(50 * time.Millisecond)
		closeSoon(t, r)
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("handshake error %v", err)
		}
	})
}

// TestCloseRacesHandshake: whenever Close comes, the client's records are
// whole and decrypt, the alerts come last and once, and the Read that ran the
// handshake fails as on a closed connection, not with a timeout.
func TestCloseRacesHandshake(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	closing := []string{"alert 1 90", "alert 1 0"}
	for i := range 200 {
		version := []uint16{VersionTLS13, VersionTLS12}[i%2]
		r := newRun(t, SunJSSE25(), version, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots})
		done := make(chan error, 1)
		go func() {
			_, err := r.c.Read(make([]byte, 1))
			done <- err
		}()
		time.Sleep(time.Duration(i) * 20 * time.Microsecond)
		if err := r.c.Close(); err != nil {
			t.Fatalf("%x, run %d: Close: %v", version, i, err)
		}
		if err := <-done; err == nil || uIsTimeout(err) {
			t.Fatalf("%x, run %d: Read error %v, want a closed connection's", version, i, err)
		}
		<-r.gone
		got := uSummary(r.records())
		n := slices.Index(got, closing[0])
		if n >= 0 && !slices.Equal(got[n:], closing) {
			t.Fatalf("%x, run %d: client records %q", version, i, got)
		}
	}
}

// TestFullRecords: OpenSSL and the JDK fill each application data record
// from the first write on; Go starts with records that fit a TCP segment.
func TestFullRecords(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	const segment, large = 8192, 40000
	for _, st := range []struct {
		name      string
		stack     Stack
		full      bool
		padding13 int
	}{{"Go", Stack{}, false, 0}, {"OpenSSL3", OpenSSL3(), true, 0}, {"SunJSSE25", SunJSSE25(), true, 16}} {
		for _, version := range []uint16{VersionTLS12, VersionTLS13} {
			r := newRun(t, st.stack, version, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots})
			if err := r.c.Handshake(); err != nil {
				t.Fatal(err)
			}
			if err := <-r.server; err != nil {
				t.Fatal(err)
			}
			for _, n := range []int{segment, large} {
				if _, err := r.c.Write(make([]byte, n)); err != nil {
					t.Fatal(err)
				}
			}
			r.c.Close()
			var sizes []int
			for _, rec := range r.records() {
				if rec.inner == recordTypeApplicationData {
					sizes = append(sizes, len(rec.content))
				}
			}
			if !st.full {
				if sizes[0] >= segment {
					t.Errorf("%s %x: a first record of %d bytes, want Go's small one", st.name, version, sizes[0])
				}
				continue
			}
			full := maxPlaintext
			if version == VersionTLS13 && st.padding13 > 0 {
				full -= 1 + st.padding13
			}
			if want := []int{segment, full, full, large - 2*full}; !slices.Equal(sizes, want) {
				t.Errorf("%s %x: application data records of %v bytes, want %v", st.name, version, sizes, want)
			}
		}
	}
}
