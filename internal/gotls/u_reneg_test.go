package tls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"net"
	"reflect"
	"slices"
	"testing"
)

func renegInputSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0x009e, 0x00ff},
		Extensions: []Extension{
			&SNIExtension{},
			&RenegotiationInfoExtension{},
			&SupportedPointsExtension{Formats: []uint8{0}},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256, 0x0100, stdtls.X25519MLKEM768}},
			&SessionTicketExtension{},
			&ALPNExtension{Protocols: []string{"h2", "http/1.1"}},
			&ApplicationSettingsExtension{Protocols: []string{"h2"}},
			&EncryptThenMACExtension{},
			&ExtendedMasterSecretExtension{},
			&SignatureAlgorithmsExtension{Schemes: []stdtls.SignatureScheme{stdtls.PSSWithSHA256, stdtls.ECDSAWithP256AndSHA256, 0x081a, 0x0905}},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13, VersionTLS12}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{pskModeDHE}},
			&KeyShareExtension{Groups: []stdtls.CurveID{stdtls.X25519}},
			&GenericExtension{ID: 27, Data: []byte{2, 0, 1}},
			&GenericExtension{ID: extensionCertificateAuthorities, Data: []byte{0, 2, 0, 0}},
			&PostHandshakeAuthExtension{},
			&CookieExtension{},
			&GenericExtension{ID: extensionEarlyData},
			&PreSharedKeyExtension{},
		},
	}
}

func specIDs(s *ClientHelloSpec) []uint16 {
	var ids []uint16
	for _, e := range s.Extensions {
		ids = append(ids, e.ExtensionID())
	}
	return ids
}

func TestRenegotiationSpec(t *testing.T) {
	in := renegInputSpec()
	before := specIDs(in)

	o := uRenegotiationSpec(in, RenegOpenSSL)
	if got, want := specIDs(o), []uint16{0, 65281, 11, 10, 35, 22, 23, 13}; !reflect.DeepEqual(got, want) {
		t.Errorf("OpenSSL extensions %v, want %v", got, want)
	}
	if want := []uint16{TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0x009e}; !slices.Equal(o.CipherSuites, want) {
		t.Errorf("OpenSSL suites %x, want %x", o.CipherSuites, want)
	}
	for _, e := range o.Extensions {
		switch e := e.(type) {
		case *SupportedCurvesExtension:
			if !slices.Equal(e.Curves, []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}) {
				t.Errorf("OpenSSL groups %v", e.Curves)
			}
		case *SignatureAlgorithmsExtension:
			if !slices.Equal(e.Schemes, []stdtls.SignatureScheme{stdtls.PSSWithSHA256, stdtls.ECDSAWithP256AndSHA256}) {
				t.Errorf("OpenSSL schemes %v", e.Schemes)
			}
		}
	}
	if err := o.Validate(); err != nil {
		t.Errorf("OpenSSL renegotiation spec invalid: %v", err)
	}

	j := uRenegotiationSpec(in, RenegSunJSSE)
	if got, want := specIDs(j), slices.DeleteFunc(slices.Clone(before), func(id uint16) bool {
		return id == extensionCookie || id == extensionEarlyData || id == extensionPreSharedKey
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("SunJSSE extensions %v, want %v", got, want)
	}
	if want := []uint16{TLS_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0x009e}; !slices.Equal(j.CipherSuites, want) {
		t.Errorf("SunJSSE suites %x, want %x", j.CipherSuites, want)
	}

	dropped := func(ids ...uint16) []uint16 {
		return slices.DeleteFunc(slices.Clone(before), func(id uint16) bool {
			return slices.Contains(append(ids, extensionCookie, extensionEarlyData, extensionPreSharedKey), id)
		})
	}
	wantB, shuffled := dropped(extensionALPN, 17613), false
	for range 20 {
		b := uRenegotiationSpec(in, RenegBoringSSL)
		got := specIDs(b)
		if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(wantB))) {
			t.Fatalf("BoringSSL extensions %v, want %v in any order", got, wantB)
		}
		shuffled = shuffled || !slices.Equal(got, wantB)
		if !slices.Equal(b.CipherSuites, j.CipherSuites) {
			t.Errorf("BoringSSL suites %x, want %x", b.CipherSuites, j.CipherSuites)
		}
	}
	if !shuffled {
		t.Error("BoringSSL renegotiation hellos keep the first order")
	}

	n := uRenegotiationSpec(in, RenegNSS)
	if got, want := specIDs(n), dropped(extensionALPN, 27); !reflect.DeepEqual(got, want) {
		t.Errorf("NSS extensions %v, want %v", got, want)
	}
	if !slices.Equal(n.CipherSuites, j.CipherSuites) {
		t.Errorf("NSS suites %x, want %x", n.CipherSuites, j.CipherSuites)
	}
	for _, e := range n.Extensions {
		if ks, ok := e.(*KeyShareExtension); ok && len(ks.Groups) != 0 {
			t.Errorf("NSS key shares %v, want none", ks.Groups)
		}
	}

	if !reflect.DeepEqual(specIDs(in), before) || len(in.CipherSuites) != 4 {
		t.Error("the profile's spec changed")
	}
}

func TestRenegotiationSession(t *testing.T) {
	ticket := []byte("ticket")
	serverID := bytes.Repeat([]byte{7}, 32)
	hash := sha256.Sum256(ticket)
	for _, tc := range []struct {
		name     string
		mode     RenegMode
		session  *SessionState
		serverID []byte
		wantSID  []byte // when not random; nil is empty
		random   bool
		offered  bool
	}{
		{"openssl ticket", RenegOpenSSL, &SessionState{ticket: ticket}, nil, hash[:], false, true},
		{"openssl ticket, resumed", RenegOpenSSL, &SessionState{ticket: ticket}, hash[:], hash[:], false, true},
		{"openssl stateful", RenegOpenSSL, &SessionState{}, serverID, serverID, false, true},
		{"openssl nothing", RenegOpenSSL, &SessionState{}, nil, nil, false, false},
		{"jsse ticket", RenegSunJSSE, &SessionState{ticket: ticket}, nil, nil, true, true},
		{"jsse ticket, resumed", RenegSunJSSE, &SessionState{ticket: ticket}, serverID, serverID, false, true},
		{"jsse nothing", RenegSunJSSE, nil, nil, nil, true, false},
		{"boringssl ticket", RenegBoringSSL, &SessionState{ticket: ticket}, serverID, nil, false, false},
		{"nss ticket", RenegNSS, &SessionState{ticket: ticket}, serverID, nil, false, false},
	} {
		var r *uRenegSession
		if tc.session != nil || tc.serverID != nil {
			r = &uRenegSession{session: tc.session, serverID: tc.serverID}
		}
		tk, sid, offered, err := uRenegotiationOffer(tc.mode, r, rand.Reader)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (offered != nil) != tc.offered {
			t.Errorf("%s: offered %v", tc.name, offered != nil)
		}
		if tc.offered && !bytes.Equal(tk, tc.session.ticket) || !tc.offered && tk != nil {
			t.Errorf("%s: ticket %q", tc.name, tk)
		}
		switch {
		case tc.random:
			if len(sid) != 32 || bytes.Equal(sid, serverID) || bytes.Equal(sid, hash[:]) {
				t.Errorf("%s: want a random session ID, got %x", tc.name, sid)
			}
		case !bytes.Equal(sid, tc.wantSID):
			t.Errorf("%s: session ID %x, want %x", tc.name, sid, tc.wantSID)
		}
	}
}

func TestRenegotiationFailureWithoutCache(t *testing.T) {
	client, server := net.Pipe()
	go func() { readRecord(server); server.Close() }()
	cfg := &Config{ServerName: "example.com", InsecureSkipVerify: true, MaxVersion: VersionTLS12}
	c := UClientWithStack(client, cfg, handshakeSpec(t, VersionTLS12), OpenSSL3())
	c.handshakes, c.vers = 1, VersionTLS12
	c.u.reneg = &uRenegSession{session: &SessionState{version: VersionTLS12}, serverID: bytes.Repeat([]byte{7}, 32)}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a failed renegotiation panicked: %v", r)
		}
	}()
	if err := c.clientHandshake(context.Background()); err == nil {
		t.Fatal("renegotiation against a closed server succeeded")
	}
}

func TestRenegotiationRequiresSecureRenegotiation(t *testing.T) {
	c := &Conn{config: &Config{}, u: &uState{stack: OpenSSL3()}}
	if got := c.uRenegotiation(); got != RenegotiateNever {
		t.Errorf("without renegotiation_info: %v, want RenegotiateNever", got)
	}
	c.secureRenegotiation = true
	if got := c.uRenegotiation(); got != RenegotiateFreelyAsClient {
		t.Errorf("with renegotiation_info: %v", got)
	}
	g := &Conn{config: &Config{Renegotiation: RenegotiateOnceAsClient}}
	if got := g.uRenegotiation(); got != RenegotiateOnceAsClient {
		t.Errorf("Go stack: %v", got)
	}
}

func TestNoKeyingMaterialUnderStackRenegotiation(t *testing.T) {
	c := &Conn{config: &Config{}, u: &uState{stack: SunJSSE25()}, vers: VersionTLS12,
		extMasterSecret: true, secureRenegotiation: true}
	c.ekm = func(string, []byte, int) ([]byte, error) { return []byte{1}, nil }
	st := c.connectionStateLocked()
	if _, err := st.ExportKeyingMaterial("x", nil, 1); err == nil {
		t.Fatal("keying material exported on a connection that renegotiates")
	}
}

func TestRenegAppDataBounded(t *testing.T) {
	c := &Conn{u: &uState{stack: OpenSSL3(), renegHello: true}}
	if c.uKeepRenegAppData(nil) {
		t.Error("kept an empty record, which Go's useless-record limit should see")
	}
	rec := make([]byte, maxPlaintext)
	n := 0
	for ; n < 1000 && c.uKeepRenegAppData(rec); n++ {
	}
	if n*maxPlaintext > uMaxRenegData || n == 0 {
		t.Errorf("kept %d records, %d bytes, cap %d", n, n*maxPlaintext, uMaxRenegData)
	}
}
