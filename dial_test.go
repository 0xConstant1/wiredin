package wiredin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/testpeer"
)

func TestDialContextServerName(t *testing.T) {
	p := testpeer.Start(t, nil)
	addr := "localhost:" + p.Addr[strings.LastIndex(p.Addr, ":")+1:]
	c, err := DialContext(context.Background(), "tcp", addr, &tls.Config{RootCAs: p.Roots}, tls13Profile(),
		WithServerNameToVerify("peer.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
	if got := p.Hellos()[0].ServerName; got != "localhost" {
		t.Fatalf("SNI = %q", got)
	}
}

func TestDialContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err = DialContext(ctx, "tcp", ln.Addr().String(), &tls.Config{ServerName: "x"}, tls13Profile())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	s := <-accepted
	defer s.Close()
	s.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.Copy(io.Discard, s); err != nil {
		t.Fatalf("client conn left open: %v", err)
	}
}

func TestServerNameToVerifyRejects(t *testing.T) {
	p := testpeer.Start(t, nil)
	_, err := dialPeer(t, p, p.ClientConfig(), tls13Profile(), WithServerNameToVerify("other.test"))
	var herr x509.HostnameError
	if !errors.As(err, &herr) {
		t.Fatalf("err = %v", err)
	}
}

func TestSkipTimeVerify(t *testing.T) {
	p := testpeer.Start(t, nil)
	cfg := p.ClientConfig()
	cfg.Time = func() time.Time { return time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC) }
	_, err := dialPeer(t, p, cfg, tls13Profile())
	var cerr x509.CertificateInvalidError
	if !errors.As(err, &cerr) {
		t.Fatalf("plain dial: err = %v", err)
	}
	c, err := dialPeer(t, p, cfg, tls13Profile(), WithSkipTimeVerify())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo(t, c)
}
