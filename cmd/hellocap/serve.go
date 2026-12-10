package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	wiredin "github.com/0xConstant1/wiredin"
)

// serve answers TLS on ln with a certificate ca signs for each client's
// server name, and writes each connection's ClientHello to dir as
// <server name>-<n>.hex, n counting that name's connections from 1. A
// connection gets session tickets, http/1.1 in ALPN if it offers ALPN, and
// one HTTP/1.1 response, then closes,
// so the client's next request is a new connection that can resume.
func serve(ln net.Listener, ca tls.Certificate, dir string) error {
	s := &server{ca: ca, dir: dir, certs: map[string]*tls.Certificate{}, seen: map[string]int{}}
	// http/1.1 where the client offers it, as an HTTP/1.1 server answers.
	s.config = &tls.Config{GetCertificate: s.certificate, NextProtos: []string{"http/1.1"}}
	// One key for every connection's clone of the config, so that tickets
	// from one connection resume on the next.
	var key [32]byte
	rand.Read(key[:])
	s.config.SetSessionTicketKeys([][32]byte{key})
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

type server struct {
	ca     tls.Certificate
	dir    string
	config *tls.Config
	mu     sync.Mutex
	certs  map[string]*tls.Certificate
	seen   map[string]int
}

func (s *server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	raw, err := readHello(c)
	if err != nil {
		fmt.Println(c.RemoteAddr(), err)
		return
	}
	var name string
	cfg := s.config.Clone()
	cfg.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		name = hi.ServerName
		return nil, nil
	}
	tc := tls.Server(&replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(raw), c)}, cfg)
	herr := tc.Handshake()
	if name == "" {
		name = "no-sni"
	}
	s.mu.Lock()
	s.seen[name]++
	n := s.seen[name]
	s.mu.Unlock()
	file := filepath.Join(s.dir, fmt.Sprintf("%s-%d.hex", name, n))
	if err := os.WriteFile(file, []byte(hex.EncodeToString(raw)+"\n"), 0o644); err != nil {
		fmt.Println(err)
		return
	}
	status := fmt.Sprintf("resumed %v", tc.ConnectionState().DidResume)
	if herr != nil {
		status = "handshake: " + herr.Error()
	}
	fmt.Printf("%s: %d bytes, offers a session: %v, %s\n", filepath.Base(file), len(raw), offersSession(raw), status)
	if herr != nil {
		return
	}
	br := bufio.NewReader(tc)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
	tc.Close()
}

// offersSession reports whether the hello offers a TLS 1.3 session.
func offersSession(raw []byte) bool {
	spec, err := wiredin.ParseClientHello(raw)
	if err != nil {
		return false
	}
	for _, e := range spec.Extensions {
		if _, ok := e.(*wiredin.PreSharedKeyExtension); ok {
			return true
		}
	}
	return false
}

// certificate returns a certificate for the hello's server name, signed by
// the CA, so clients that verify the server finish the handshake and keep
// its tickets.
func (s *server) certificate(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hi.ServerName
	if name == "" {
		name = "localhost"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.certs[name]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	caCert, err := x509.ParseCertificate(s.ca.Certificate[0])
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, s.ca.PrivateKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, s.ca.Certificate[0]}, PrivateKey: key}
	s.certs[name] = c
	return c, nil
}

// replayConn reads the bytes already taken from Conn before the rest.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) { return c.r.Read(b) }
