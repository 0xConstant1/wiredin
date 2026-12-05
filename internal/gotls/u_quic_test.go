package tls

import (
	"context"
	stdtls "crypto/tls"
	"slices"
	"testing"
)

func quicSpec() *ClientHelloSpec {
	return &ClientHelloSpec{
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256},
		Extensions: []Extension{
			&SNIExtension{},
			&ALPNExtension{Protocols: []string{"h3"}},
			&SupportedCurvesExtension{Curves: []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}},
			&SignatureAlgorithmsExtension{Schemes: []stdtls.SignatureScheme{
				stdtls.ECDSAWithP256AndSHA256, stdtls.PSSWithSHA256, stdtls.PKCS1WithSHA256,
			}},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{pskModeDHE}},
			&KeyShareExtension{Groups: []stdtls.CurveID{stdtls.X25519}},
			&QUICTransportParametersExtension{},
			&EarlyDataExtension{},
			&PreSharedKeyExtension{},
		},
	}
}

func newTestUQUICClient(t *testing.T, config *QUICConfig, stack Stack) *testQUICConn {
	q := &testQUICConn{t: t, conn: UQUICClient(config, quicSpec(), stack)}
	t.Cleanup(func() { q.conn.Close() })
	return q
}

func quicConfigs() (cli, srv *QUICConfig) {
	cli = &QUICConfig{TLSConfig: testConfigClient.Clone()}
	cli.TLSConfig.NextProtos = []string{"h3"}
	srv = &QUICConfig{TLSConfig: testConfigServer.Clone()}
	srv.TLSConfig.MinVersion = VersionTLS13
	srv.TLSConfig.NextProtos = []string{"h3"}
	return cli, srv
}

func TestUQUICHandshake(t *testing.T) {
	cliConfig, srvConfig := quicConfigs()
	var exts []uint16
	srvConfig.TLSConfig.GetConfigForClient = func(h *ClientHelloInfo) (*Config, error) {
		exts = h.Extensions
		return nil, nil
	}
	cli := newTestUQUICClient(t, cliConfig, Stack{})
	cli.conn.SetTransportParameters([]byte{1, 2, 3})
	srv := newTestQUICServer(t, srvConfig)
	srv.conn.SetTransportParameters(nil)
	if err := runTestQUICConnection(context.Background(), cli, srv, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(srv.gotParams, []byte{1, 2, 3}) {
		t.Errorf("server got transport parameters %x", srv.gotParams)
	}
	want := []uint16{extensionServerName, extensionALPN, extensionSupportedCurves, extensionSignatureAlgorithms,
		extensionSupportedVersions, extensionPSKModes, extensionKeyShare, extensionQUICTransportParameters}
	if !slices.Equal(exts, want) {
		t.Errorf("server saw extensions %d, want %d", exts, want)
	}
}

func TestUQUICStacks(t *testing.T) {
	for name, stack := range map[string]Stack{"OpenSSL3": OpenSSL3(), "SunJSSE25": SunJSSE25(), "BoringSSL": BoringSSL()} {
		t.Run(name, func(t *testing.T) {
			cliConfig, srvConfig := quicConfigs()
			srvConfig.TLSConfig.CurvePreferences = []CurveID{CurveP256}
			cli := newTestUQUICClient(t, cliConfig, stack)
			cli.conn.SetTransportParameters(nil)
			srv := newTestQUICServer(t, srvConfig)
			srv.conn.SetTransportParameters(nil)
			if err := runTestQUICConnection(context.Background(), cli, srv, nil); err != nil {
				t.Fatal(err)
			}
			if !cli.conn.ConnectionState().HelloRetryRequest {
				t.Error("no HelloRetryRequest")
			}
		})
	}
}

func TestUQUICEarlyData(t *testing.T) {
	cliConfig, srvConfig := quicConfigs()
	cliConfig.TLSConfig.ClientSessionCache = NewLRUClientSessionCache(1)
	var exts []uint16
	srvConfig.TLSConfig.GetConfigForClient = func(h *ClientHelloInfo) (*Config, error) {
		exts = h.Extensions
		return nil, nil
	}
	for i := range 2 {
		cli := newTestUQUICClient(t, cliConfig, Stack{})
		cli.conn.SetTransportParameters(nil)
		srv := newTestQUICServer(t, srvConfig)
		srv.conn.SetTransportParameters(nil)
		srv.ticketOpts.EarlyData = true
		if err := runTestQUICConnection(context.Background(), cli, srv, nil); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			continue
		}
		if !cli.conn.ConnectionState().DidResume {
			t.Fatal("no resumption")
		}
		if !slices.Contains(exts, extensionEarlyData) || exts[len(exts)-1] != extensionPreSharedKey {
			t.Errorf("resumed hello extensions %d", exts)
		}
		if cli.writeSecret[QUICEncryptionLevelEarly].secret == nil {
			t.Error("no 0-RTT write secret")
		}
	}
}
