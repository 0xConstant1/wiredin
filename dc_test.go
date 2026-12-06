package wiredin

import (
	"bytes"
	"crypto/tls"
	"reflect"
	"testing"
)

func TestDelegatedCredentialsJSON(t *testing.T) {
	s := &ClientHelloSpec{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, Extensions: []Extension{
		&DelegatedCredentialsExtension{Schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithSHA1}},
	}}
	b, err := MarshalSpecJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`{"name":"delegated_credentials","schemes":["ecdsa_secp256r1_sha256","ecdsa_sha1"]}`)) {
		t.Errorf("JSON %s", b)
	}
	got, err := UnmarshalSpecJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Errorf("read back %#v", got.Extensions[0])
	}
	if !hasExtension[*DelegatedCredentialsExtension](Firefox().Spec()) || !hasExtension[*DelegatedCredentialsExtension](must(ParseClientHello(firefoxCapture(t)))) {
		t.Error("Firefox has no typed delegated_credentials")
	}
}

func TestPeerApplicationSettingsWithoutALPS(t *testing.T) {
	var c UConn
	if c.PeerApplicationSettings() != nil {
		t.Error("settings without a connection")
	}
}
