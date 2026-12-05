// Package testpeer runs an in-process TLS server for tests.
package testpeer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

const (
	serverName = "peer.test"
	publicName = "public.peer.test"
)

type Peer struct {
	Addr       string
	ServerName string
	PublicName string // also on the certificates, for ECH configs
	Roots      *x509.CertPool

	mu     sync.Mutex
	hellos []*tls.ClientHelloInfo
	states []tls.ConnectionState
}

var (
	certsOnce sync.Once
	certs     []tls.Certificate
	roots     *x509.CertPool
	certsErr  error
)

func Start(tb testing.TB, configure func(*tls.Config)) *Peer {
	tb.Helper()
	certsOnce.Do(makeCerts)
	if certsErr != nil {
		tb.Fatal(certsErr)
	}
	p := &Peer{ServerName: serverName, PublicName: publicName, Roots: roots}
	cfg := &tls.Config{
		Certificates: certs,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			p.mu.Lock()
			p.hellos = append(p.hellos, h)
			p.mu.Unlock()
			return nil, nil
		},
	}
	if configure != nil {
		configure(cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	p.Addr = ln.Addr().String()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.serve(tls.Server(c, cfg))
			}()
		}
	}()
	tb.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return p
}

func (p *Peer) serve(c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		return
	}
	p.mu.Lock()
	p.states = append(p.states, c.ConnectionState())
	p.mu.Unlock()
	io.Copy(c, c)
}

func (p *Peer) ClientConfig() *tls.Config {
	return &tls.Config{ServerName: p.ServerName, RootCAs: p.Roots}
}

func (p *Peer) Hellos() []*tls.ClientHelloInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*tls.ClientHelloInfo(nil), p.hellos...)
}

func (p *Peer) States() []tls.ConnectionState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]tls.ConnectionState(nil), p.states...)
}

func makeCerts() {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		certsErr = err
		return
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "testpeer CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		certsErr = err
		return
	}
	ca, _ := x509.ParseCertificate(caDER)
	roots = x509.NewCertPool()
	roots.AddCert(ca)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		certsErr = err
		return
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		certsErr = err
		return
	}
	for i, key := range []crypto.Signer{ecKey, rsaKey} {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject:      pkix.Name{CommonName: serverName},
			DNSNames:     []string{serverName, publicName},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
		if err != nil {
			certsErr = err
			return
		}
		certs = append(certs, tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key})
	}
}
