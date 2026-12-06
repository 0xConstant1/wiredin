package wiredin

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestRecordSizeLimitJSON(t *testing.T) {
	s := &ClientHelloSpec{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, Extensions: []Extension{
		&RecordSizeLimitExtension{Limit: 0x4001},
	}}
	b, err := MarshalSpecJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`{"name":"record_size_limit","limit":16385}`)) {
		t.Errorf("JSON %s", b)
	}
	got, err := UnmarshalSpecJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Errorf("read back %#v", got.Extensions[0])
	}
	for name, spec := range map[string]*ClientHelloSpec{"capture": must(ParseClientHello(firefoxCapture(t))), "preset": Firefox().Spec()} {
		if !hasExtension[*RecordSizeLimitExtension](spec) {
			t.Errorf("Firefox %s has no typed record_size_limit", name)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestQUICRejectsRecordSizeLimit(t *testing.T) {
	p := testProfile(func() *ClientHelloSpec {
		s := quicProfile().Spec()
		s.Extensions = append([]Extension{&RecordSizeLimitExtension{Limit: 0x4001}}, s.Extensions...)
		return s
	})
	if _, err := QUICClient(&tls.QUICConfig{}, p); err == nil || !strings.Contains(err.Error(), "record_size_limit") {
		t.Errorf("err = %v", err)
	}
}

func firefoxCapture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/browsers/firefox161.hex")
	if err != nil {
		t.Fatal(err)
	}
	hello, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return hello
}
