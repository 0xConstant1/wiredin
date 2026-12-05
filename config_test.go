package wiredin

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"reflect"
	"slices"
	"strings"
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

func TestConfigUnsupported(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"EncryptedClientHelloConfigList", &tls.Config{EncryptedClientHelloConfigList: []byte{1}}},
		{"EncryptedClientHelloRejectionVerify", &tls.Config{EncryptedClientHelloRejectionVerify: func(tls.ConnectionState) error { return nil }}},
	} {
		_, err := UClient(nil, c.cfg, tls13Profile())
		if err == nil || !strings.Contains(err.Error(), c.name) {
			t.Errorf("%s: err = %v", c.name, err)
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
