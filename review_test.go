package wiredin

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func tls12NoVersionsSpec() *ClientHelloSpec {
	s := testSpec(tls.VersionTLS12)
	s.Extensions = slices.DeleteFunc(s.Extensions, func(e Extension) bool {
		switch e.(type) {
		case *SupportedVersionsExtension, *KeyShareExtension, *PSKKeyExchangeModesExtension, *PreSharedKeyExtension:
			return true
		}
		return false
	})
	return s
}

func TestTLS12WithoutSupportedVersions(t *testing.T) {
	p := testpeer.Start(t, nil)
	prof := testProfile(tls12NoVersionsSpec)
	c, err := dialPeer(t, p, nil, prof)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c)
	c.Close()
	if !resumes(t, p, tls.NewLRUClientSessionCache(4), prof) {
		t.Fatal("TLS 1.2 spec without supported_versions did not resume")
	}
}

func TestSkipTimeVerifyNeedsName(t *testing.T) {
	p := testpeer.Start(t, nil)
	_, err := dialPeer(t, p, &tls.Config{RootCAs: p.Roots}, tls13Profile(), WithSkipTimeVerify())
	if err == nil || !strings.Contains(err.Error(), "ServerName") {
		t.Fatalf("err = %v", err)
	}
}

func TestNilSpec(t *testing.T) {
	_, err := UClient(nil, nil, testProfile(func() *ClientHelloSpec { return nil }))
	if err == nil {
		t.Fatal("nil spec accepted")
	}
}

func TestUnwrapLeavesErrorIntact(t *testing.T) {
	e := &stdError{err: errors.New("x"), std: make([]error, 1, 4)}
	e.std[0] = x509.UnknownAuthorityError{}
	e.Unwrap()
	if e.std[:cap(e.std)][1] != nil {
		t.Fatal("Unwrap wrote into the error's own slice")
	}
}

func TestCacheUnusedWithoutPSKAfterResume(t *testing.T) {
	p := testpeer.Start(t, nil)
	cache := tls.NewLRUClientSessionCache(4)
	if !resumes(t, p, cache, tls13Profile()) {
		t.Fatal("PSK profile did not resume")
	}
	noPSK := testProfile(func() *ClientHelloSpec {
		s := testSpec(tls.VersionTLS13)
		s.Extensions = s.Extensions[:len(s.Extensions)-1]
		return s
	})
	cfg := p.ClientConfig()
	cfg.ClientSessionCache = cache
	c, err := dialPeer(t, p, cfg, noPSK)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
	if c.ConnectionState().DidResume {
		t.Fatal("resumed without a pre_shared_key extension")
	}
	h := p.Hellos()
	if slices.Contains(h[len(h)-1].Extensions, 41) {
		t.Fatal("hello carries pre_shared_key")
	}
}
