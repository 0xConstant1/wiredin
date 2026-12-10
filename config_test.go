package wiredin

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
	"github.com/0xConstant1/wiredin/testpeer"
)

func TestConfigFieldsClassified(t *testing.T) {
	typ := reflect.TypeFor[tls.Config]()
	names := map[string]bool{}
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		names[f.Name] = true
		if _, ok := configFields[f.Name]; !ok {
			t.Errorf("tls.Config.%s is not classified", f.Name)
		}
	}
	for name := range configFields {
		if !names[name] {
			t.Errorf("configFields has %s, which tls.Config lacks", name)
		}
	}
}

func TestConfigCopied(t *testing.T) {
	c := &tls.Config{
		Rand:                        rand.Reader,
		Time:                        time.Now,
		RootCAs:                     x509.NewCertPool(),
		ServerName:                  "x",
		InsecureSkipVerify:          true,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		Renegotiation:               tls.RenegotiateOnceAsClient,
		KeyLogWriter:                io.Discard,
		VerifyPeerCertificate:       func([][]byte, [][]*x509.Certificate) error { return nil },
	}
	g, err := convertConfig(c, testSpec(tls.VersionTLS13), Stack{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gv := reflect.ValueOf(g).Elem()
	for name, class := range configFields {
		if class != fieldCopied {
			continue
		}
		if !reflect.ValueOf(c).Elem().FieldByName(name).IsZero() && gv.FieldByName(name).IsZero() {
			t.Errorf("%s was not copied", name)
		} else if reflect.ValueOf(c).Elem().FieldByName(name).IsZero() {
			t.Errorf("test does not set %s", name)
		}
	}
	if !slices.Equal(g.CurvePreferences, []gotls.CurveID{gotls.X25519}) {
		t.Errorf("Go generates its own share for %v; want only X25519", g.CurvePreferences)
	}
	if g.MinVersion != gotls.VersionTLS12 || g.MaxVersion != gotls.VersionTLS13 {
		t.Errorf("versions %x..%x", g.MinVersion, g.MaxVersion)
	}
}

// TestWithALPN checks that WithALPN replaces the profile's protocols and
// trims ALPS to those still offered, and with none sends neither.
func TestWithALPN(t *testing.T) {
	for _, c := range []struct {
		protos []string
		alps   []string // nil: no ALPS extension
	}{
		{[]string{"http/1.1"}, nil},
		{[]string{"h2"}, []string{"h2"}},
		{nil, nil},
	} {
		p := testpeer.Start(t, func(cfg *tls.Config) { cfg.NextProtos = []string{"h2", "http/1.1"} })
		conn, wc := dialRecorded(t, p, Chrome(), WithALPN(c.protos...))
		want := ""
		if len(c.protos) > 0 {
			want = c.protos[0]
		}
		if got := conn.ConnectionState().NegotiatedProtocol; got != want {
			t.Errorf("%q: negotiated %q", c.protos, got)
		}
		if got := p.Hellos()[0].SupportedProtos; !slices.Equal(got, c.protos) {
			t.Errorf("%q: offered %q", c.protos, got)
		}
		_, stream := wc.all()
		_, msgs := plainHandshake(t, stream)
		spec, err := ParseClientHello(msgs[0])
		if err != nil {
			t.Fatal(err)
		}
		var alps []string
		alpn := false
		for _, e := range spec.Extensions {
			switch e := e.(type) {
			case *ApplicationSettingsExtension:
				alps = e.Protocols
			case *ALPNExtension:
				alpn = true
			}
		}
		if alpn != (len(c.protos) > 0) {
			t.Errorf("%q: ALPN extension sent: %v", c.protos, alpn)
		}
		if !slices.Equal(alps, c.alps) {
			t.Errorf("%q: ALPS %q, want %q", c.protos, alps, c.alps)
		}
	}
	for _, protos := range [][]string{{""}, {"h2", ""}} {
		if _, err := UClient(nil, &tls.Config{}, Chrome(), WithALPN(protos...)); err == nil {
			t.Errorf("WithALPN(%q) accepted", protos)
		}
	}
}

func TestConfigSpecFieldsIgnored(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.NextProtos = []string{"x", "h2"} })
	cfg := p.ClientConfig()
	cfg.NextProtos = []string{"x"}
	cfg.MaxVersion = tls.VersionTLS12
	c, err := dialPeer(t, p, cfg, tls13Profile())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	st := c.ConnectionState()
	if st.NegotiatedProtocol != "h2" || st.Version != tls.VersionTLS13 {
		t.Fatalf("alpn %q version %x", st.NegotiatedProtocol, st.Version)
	}
	if got := p.Hellos()[0].SupportedProtos; !reflect.DeepEqual(got, []string{"h2"}) {
		t.Fatalf("offered %q", got)
	}
}
