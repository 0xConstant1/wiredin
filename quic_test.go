package wiredin

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
	"github.com/0xConstant1/wiredin/testpeer"
)

func quicProfile() Profile {
	return testProfile(func() *ClientHelloSpec {
		return &ClientHelloSpec{
			CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
			Extensions: []Extension{
				&SNIExtension{},
				&ALPNExtension{Protocols: []string{"h3"}},
				&SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256}},
				&SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
				}},
				&SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
				&PSKKeyExchangeModesExtension{Modes: []uint8{1}},
				&KeyShareExtension{Groups: []tls.CurveID{tls.X25519}},
				&QUICTransportParametersExtension{},
				&EarlyDataExtension{},
				&PreSharedKeyExtension{},
			},
		}
	})
}

// quicServer returns a peer that records hellos and a QUIC server config for it.
func quicServer(t *testing.T) (*testpeer.Peer, *tls.Config) {
	var cfg *tls.Config
	p := testpeer.Start(t, func(c *tls.Config) { cfg = c })
	cfg = cfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"h3"}
	return p, cfg
}

func quicClientConfig(p *testpeer.Peer) *tls.QUICConfig {
	c := p.ClientConfig()
	c.NextProtos = []string{"h3"}
	return &tls.QUICConfig{TLSConfig: c}
}

// quicPair runs a handshake, moving data between the two until neither has events.
func quicPair(t *testing.T, cli *QUICConn, srv *tls.QUICConn, onEvent func(tls.QUICEvent)) {
	t.Helper()
	ctx := context.Background()
	cli.SetTransportParameters(nil)
	srv.SetTransportParameters(nil)
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var cliDone, srvDone bool
	for idle := 0; idle < 2; {
		idle++
		for e := cli.NextEvent(); e.Kind != tls.QUICNoEvent; e = cli.NextEvent() {
			idle = 0
			if onEvent != nil {
				onEvent(e)
			}
			switch e.Kind {
			case tls.QUICWriteData:
				if err := srv.HandleData(e.Level, e.Data); err != nil {
					t.Fatal(err)
				}
			case tls.QUICHandshakeDone:
				cliDone = true
			case tls.QUICStoreSession:
				if err := cli.StoreSession(e.SessionState); err != nil {
					t.Fatal(err)
				}
			case tls.QUICErrorEvent:
				t.Fatal(e.Err)
			}
		}
		for e := srv.NextEvent(); e.Kind != tls.QUICNoEvent; e = srv.NextEvent() {
			idle = 0
			switch e.Kind {
			case tls.QUICWriteData:
				if err := cli.HandleData(e.Level, e.Data); err != nil {
					t.Fatal(err)
				}
			case tls.QUICHandshakeDone:
				srvDone = true
				if err := srv.SendSessionTicket(tls.QUICSessionTicketOptions{EarlyData: true}); err != nil {
					t.Fatal(err)
				}
			case tls.QUICErrorEvent:
				t.Fatal(e.Err)
			}
		}
	}
	if !cliDone || !srvDone {
		t.Fatal("handshake incomplete")
	}
}

func TestQUICEventKinds(t *testing.T) {
	pairs := [][2]int{
		{int(gotls.QUICNoEvent), int(tls.QUICNoEvent)},
		{int(gotls.QUICSetReadSecret), int(tls.QUICSetReadSecret)},
		{int(gotls.QUICSetWriteSecret), int(tls.QUICSetWriteSecret)},
		{int(gotls.QUICWriteData), int(tls.QUICWriteData)},
		{int(gotls.QUICTransportParameters), int(tls.QUICTransportParameters)},
		{int(gotls.QUICTransportParametersRequired), int(tls.QUICTransportParametersRequired)},
		{int(gotls.QUICRejectedEarlyData), int(tls.QUICRejectedEarlyData)},
		{int(gotls.QUICHandshakeDone), int(tls.QUICHandshakeDone)},
		{int(gotls.QUICResumeSession), int(tls.QUICResumeSession)},
		{int(gotls.QUICStoreSession), int(tls.QUICStoreSession)},
		{int(gotls.QUICErrorEvent), int(tls.QUICErrorEvent)},
		{int(gotls.QUICEncryptionLevelEarly), int(tls.QUICEncryptionLevelEarly)},
		{int(gotls.QUICEncryptionLevelApplication), int(tls.QUICEncryptionLevelApplication)},
	}
	for i, p := range pairs {
		if p[0] != p[1] {
			t.Errorf("pair %d: mirror %d, crypto/tls %d", i, p[0], p[1])
		}
	}
}

func TestQUICClient(t *testing.T) {
	p, srvConfig := quicServer(t)
	cli, err := QUICClient(quicClientConfig(p), quicProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := tls.QUICServer(&tls.QUICConfig{TLSConfig: srvConfig})
	defer srv.Close()
	quicPair(t, cli, srv, nil)
	if got := cli.ConnectionState().NegotiatedProtocol; got != "h3" {
		t.Errorf("ALPN %q", got)
	}
}

func TestQUICSessionEvents(t *testing.T) {
	p, srvConfig := quicServer(t)
	cfg := quicClientConfig(p)
	cfg.EnableSessionEvents = true
	cfg.TLSConfig.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	var stored, resumed int
	for i := range 2 {
		cli, err := QUICClient(cfg, quicProfile())
		if err != nil {
			t.Fatal(err)
		}
		srv := tls.QUICServer(&tls.QUICConfig{TLSConfig: srvConfig})
		quicPair(t, cli, srv, func(e tls.QUICEvent) {
			switch e.Kind {
			case tls.QUICStoreSession:
				stored++
			case tls.QUICResumeSession:
				resumed++
				if !e.SessionState.EarlyData {
					t.Error("resumed session does not allow early data")
				}
				e.SessionState.EarlyData = false
			}
		})
		if got := cli.ConnectionState().DidResume; got != (i == 1) {
			t.Errorf("connection %d: DidResume %v", i, got)
		}
		cli.Close()
		srv.Close()
	}
	if stored == 0 || resumed != 1 {
		t.Fatalf("%d store events, %d resume events", stored, resumed)
	}
	if exts := p.Hellos()[1].Extensions; !slices.Contains(exts, 41) || slices.Contains(exts, 42) {
		t.Errorf("resumed hello extensions %d", exts)
	}
}

func TestQUICClientErrors(t *testing.T) {
	noParams := testProfile(func() *ClientHelloSpec {
		s := quicProfile().Spec()
		s.Extensions = slices.DeleteFunc(s.Extensions, func(e Extension) bool {
			_, ok := e.(*QUICTransportParametersExtension)
			return ok
		})
		return s
	})
	withTLS12 := testProfile(func() *ClientHelloSpec {
		s := quicProfile().Spec()
		for _, e := range s.Extensions {
			if v, ok := e.(*SupportedVersionsExtension); ok {
				v.Versions = []uint16{tls.VersionTLS13, tls.VersionTLS12}
			}
		}
		return s
	})
	for _, c := range []struct {
		p    Profile
		want string
	}{
		{noParams, "needs a QUICTransportParametersExtension"},
		{withTLS12, "must offer TLS 1.3 only"},
	} {
		if _, err := QUICClient(&tls.QUICConfig{}, c.p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("err = %v, want %q", err, c.want)
		}
	}
	q, err := QUICClient(&tls.QUICConfig{}, quicProfile())
	if err != nil {
		t.Fatal(err)
	}
	if err := q.StoreSession(&tls.SessionState{}); err == nil || !strings.Contains(err.Error(), "from a QUICStoreSession event") {
		t.Errorf("StoreSession err = %v", err)
	}
}

func TestQUICStoredMapPruned(t *testing.T) {
	q, err := QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "example.com"}}, quicProfile())
	if err != nil {
		t.Fatal(err)
	}
	var states []*tls.SessionState
	for range quicMaxStored + 3 {
		s := &tls.SessionState{}
		states = append(states, s)
		q.store(s, &gotls.SessionState{})
	}
	if len(q.stored) != quicMaxStored {
		t.Errorf("kept %d states", len(q.stored))
	}
	if _, ok := q.stored[states[0]]; ok {
		t.Error("kept the oldest state")
	}
	if _, ok := q.stored[states[len(states)-1]]; !ok {
		t.Error("dropped the newest state")
	}
	q.stored = map[*tls.SessionState]*gotls.SessionState{states[0]: {}}
	q.Close()
	if len(q.stored) != 0 {
		t.Error("Close kept stored states")
	}
}

// quicHello returns the ClientHello a QUIC client of p sends.
func quicHello(t *testing.T, p Profile) []byte {
	t.Helper()
	cli, err := QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "localhost"}}, p)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cli.SetTransportParameters([]byte{1, 2, 3})
	if err := cli.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for e := cli.NextEvent(); e.Kind != tls.QUICNoEvent; e = cli.NextEvent() {
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			return e.Data
		}
	}
	t.Fatal("no ClientHello")
	return nil
}

func TestChromeQUICMatchesCapture(t *testing.T) {
	b, err := os.ReadFile("testdata/browsers/chrome158-quic.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	want, got := parsed(t, raw), parsed(t, quicHello(t, ChromeQUIC()))
	wantECH, gotECH := echPayload(want), echPayload(got)
	for _, n := range []int{wantECH, gotECH} {
		if !slices.Contains([]int{128, 160, 192, 224}, n) {
			t.Errorf("ECH payload %d", n)
		}
	}
	want.Extensions, got.Extensions = sortedByID(want.Extensions), sortedByID(got.Extensions)
	if !reflect.DeepEqual(got, want) {
		gj, _ := MarshalSpecJSON(got)
		wj, _ := MarshalSpecJSON(want)
		t.Errorf("hello\n%s\nwant\n%s", gj, wj)
	}
}

func TestChromeQUICHandshake(t *testing.T) {
	p, srvConfig := quicServer(t)
	cli, err := QUICClient(quicClientConfig(p), ChromeQUIC())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := tls.QUICServer(&tls.QUICConfig{TLSConfig: srvConfig})
	defer srv.Close()
	quicPair(t, cli, srv, nil)
	if got := cli.ConnectionState().NegotiatedProtocol; got != "h3" {
		t.Errorf("ALPN %q", got)
	}
}

func TestChromeQUICNeedsTransportParameters(t *testing.T) {
	cli, err := QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "localhost"}}, ChromeQUIC())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	e := cli.NextEvent()
	if e.Kind != tls.QUICTransportParametersRequired {
		t.Fatalf("first event %v, want QUICTransportParametersRequired", e.Kind)
	}
	for e := cli.NextEvent(); e.Kind != tls.QUICNoEvent; e = cli.NextEvent() {
		if e.Kind == tls.QUICWriteData {
			t.Fatal("sent a ClientHello without transport parameters")
		}
	}
}
