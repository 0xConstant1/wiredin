package tls

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
)

func TestRenegotiationSession(t *testing.T) {
	ticket := []byte("ticket")
	serverID := bytes.Repeat([]byte{7}, 32)
	hash := sha256.Sum256(ticket)
	for _, tc := range []struct {
		name     string
		jsse     bool
		session  *SessionState
		serverID []byte
		wantSID  []byte // when not random; nil is empty
		random   bool
		offered  bool
	}{
		{"openssl ticket", false, &SessionState{ticket: ticket}, nil, hash[:], false, true},
		{"openssl ticket, resumed", false, &SessionState{ticket: ticket}, hash[:], hash[:], false, true},
		{"openssl stateful", false, &SessionState{}, serverID, serverID, false, true},
		{"openssl nothing", false, &SessionState{}, nil, nil, false, false},
		{"jsse ticket", true, &SessionState{ticket: ticket}, nil, nil, true, true},
		{"jsse ticket, resumed", true, &SessionState{ticket: ticket}, serverID, serverID, false, true},
		{"jsse nothing", true, nil, nil, nil, true, false},
	} {
		uc := UClient(nil, &Config{ServerName: "x"}, HelloCustom)
		uc.JSSERenegotiation = tc.jsse
		uc.wiredin.renegSession, uc.wiredin.renegSessionID = tc.session, tc.serverID
		tk, sid, offered, err := uc.renegotiationSession()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (offered != nil) != tc.offered {
			t.Errorf("%s: offered %v", tc.name, offered != nil)
		}
		if tc.offered && !bytes.Equal(tk, tc.session.ticket) {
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

// TestRenegotiationHello checks against OpenSSL 3.5's renegotiation hello.
func TestRenegotiationHello(t *testing.T) {
	spec := func() *ClientHelloSpec {
		return &ClientHelloSpec{
			CipherSuites: []uint16{TLS_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				0x009e, FAKE_TLS_EMPTY_RENEGOTIATION_INFO_SCSV},
			CompressionMethods: []uint8{0},
			Extensions: []TLSExtension{
				&SNIExtension{},
				&RenegotiationInfoExtension{Renegotiation: RenegotiateFreelyAsClient},
				&SupportedPointsExtension{SupportedPoints: []uint8{0}},
				&SupportedCurvesExtension{Curves: []CurveID{X25519, CurveP256, 0x0100}},
				&SessionTicketExtension{},
				&ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&GenericExtension{Id: extensionEncryptThenMAC},
				&ExtendedMasterSecretExtension{},
				&SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{
					PSSWithSHA256, ECDSAWithP256AndSHA256, 0x081a, MLDSA65}},
				&SupportedVersionsExtension{Versions: []uint16{VersionTLS13, VersionTLS12}},
				&PSKKeyExchangeModesExtension{Modes: []uint8{pskModeDHE}},
				&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
				&UtlsCompressCertExtension{Algorithms: []CertCompressionAlgo{CertCompressionZlib}},
				&GenericExtension{Id: extensionCertificateAuthorities, Data: []byte{0, 2, 0, 0}},
				&GenericExtension{Id: extensionPostHandshakeAuth},
			},
		}
	}
	ids := func(exts []TLSExtension) []uint16 {
		var out []uint16
		for _, e := range exts {
			out = append(out, extensionID(e))
		}
		return out
	}

	for _, jsse := range []bool{false, true} {
		uc := UClient(nil, &Config{ServerName: "example.com"}, HelloCustom)
		if err := uc.ApplyPreset(spec()); err != nil {
			t.Fatal(err)
		}
		if err := uc.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		firstShare := slices.Clone(uc.HandshakeState.Hello.KeyShares[0].Data)
		uc.JSSERenegotiation = jsse
		uc.wiredin.renegSession = &SessionState{ticket: []byte("ticket")}
		if err := uc.prepareRenegotiationHello(); err != nil {
			t.Fatal(err)
		}
		hello := uc.HandshakeState.Hello
		if slices.Contains(hello.CipherSuites, FAKE_TLS_EMPTY_RENEGOTIATION_INFO_SCSV) {
			t.Errorf("jsse=%v: renegotiation hello offers TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746, 3.5)", jsse)
		}
		got := ids(uc.Extensions)
		if !jsse {
			want := []uint16{extensionServerName, extensionRenegotiationInfo, extensionSupportedPoints,
				extensionSupportedCurves, extensionSessionTicket, extensionEncryptThenMAC,
				extensionExtendedMasterSecret, extensionSignatureAlgorithms}
			if !slices.Equal(got, want) {
				t.Errorf("OpenSSL renegotiation extensions %v, want %v", got, want)
			}
			if slices.Contains(hello.CipherSuites, TLS_AES_128_GCM_SHA256) {
				t.Error("OpenSSL renegotiation hello offers TLS 1.3 suites")
			}
			for _, e := range uc.Extensions {
				switch e := e.(type) {
				case *SupportedCurvesExtension:
					if !slices.Equal(e.Curves, []CurveID{X25519, CurveP256}) {
						t.Errorf("groups %v", e.Curves)
					}
				case *SignatureAlgorithmsExtension:
					if !slices.Equal(e.SupportedSignatureAlgorithms, []SignatureScheme{PSSWithSHA256, ECDSAWithP256AndSHA256}) {
						t.Errorf("signature algorithms %v", e.SupportedSignatureAlgorithms)
					}
				}
			}
		} else {
			if len(got) != len(spec().Extensions) {
				t.Errorf("JSSE renegotiation extensions %v, want all of the first hello's", got)
			}
			if !slices.Contains(hello.CipherSuites, TLS_AES_128_GCM_SHA256) {
				t.Error("JSSE renegotiation hello dropped TLS 1.3 suites")
			}
			for _, e := range uc.Extensions {
				if ks, ok := e.(*KeyShareExtension); ok && bytes.Equal(ks.KeyShares[0].Data, firstShare) {
					t.Error("JSSE renegotiation hello reuses the first key share")
				}
			}
		}
		if !bytes.Equal(hello.SessionTicket, []byte("ticket")) {
			t.Errorf("jsse=%v: ticket %q", jsse, hello.SessionTicket)
		}
	}
}
