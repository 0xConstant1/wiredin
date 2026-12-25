package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

var _errCap = errors.New("connection outlived the cap")

// server answers the probes and writes each connection's record to out as
// <server name>-<port>-<n>.json, n counting handshakes from 1 per name and
// port.
type server struct {
	ca     tls.Certificate
	caCert *x509.Certificate
	out    string
	cap    time.Duration
	log    io.Writer

	mu    sync.Mutex
	certs map[string]*tls.Certificate
	seen  map[string]int
}

func newServer(ca tls.Certificate, out string, connCap time.Duration, log io.Writer) (*server, error) {
	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	return &server{
		ca:     ca,
		caCert: caCert,
		out:    out,
		cap:    connCap,
		log:    log,
		certs:  map[string]*tls.Certificate{},
		seen:   map[string]int{},
	}, nil
}

// serve answers ln as the probe for port until ctx ends, then waits for
// its connections to finish.
func (s *server) serve(ctx context.Context, ln net.Listener, port int) error {
	p, ok := _probes[port]
	if !ok {
		return fmt.Errorf("no probe for port %d", port)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := make(chan struct{})
	defer close(stop)
	wg.Go(func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		ln.Close()
	})
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept on %d: %w", port, err)
		}
		wg.Go(func() { s.handle(ctx, c, port, p) })
	}
}

func (s *server) handle(ctx context.Context, raw net.Conn, port int, p probe) {
	ctx, cancel := context.WithTimeoutCause(ctx, s.cap, _errCap)
	defer cancel()
	sess := &session{
		ctx:      ctx,
		raw:      &rawConn{Conn: raw},
		accepted: time.Now(),
		rec:      &transcript.HTTPConn{Port: port, Remote: raw.RemoteAddr().String()},
	}
	sess.rec.Accepted = sess.accepted
	n := 0 // set once the handshake names the server
	defer func() { s.save(*sess.rec, n) }()

	// Reads block; closing the socket is what ends them when ctx does.
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Go(func() {
		select {
		case <-ctx.Done():
		case <-done:
		}
		raw.Close()
	})
	defer wg.Wait()
	defer close(done)

	if p.mute {
		s.hear(sess)
		return
	}
	cfg := &tls.Config{
		MaxVersion:     p.maxTLS,
		GetCertificate: s.certificate,
		NextProtos:     p.protos,
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			sess.rec.SNI = hi.ServerName
			sess.rec.Offered = slices.Clone(hi.SupportedProtos)
			return nil, nil
		},
	}
	if p.maxTLS != 0 {
		// Each connection's config makes ticket keys of its own; these are shared, so
		// that a client that kept a ticket resumes.
		cfg.SetSessionTicketKeys([][32]byte{{1}})
	}
	sess.tc = tls.Server(sess.raw, cfg)
	hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
	err := sess.tc.HandshakeContext(hctx)
	hcancel()
	n = s.number(sess.rec)
	if err != nil {
		sess.end("error", "handshake: "+err.Error())
		return
	}
	sess.rec.ALPN = sess.tc.ConnectionState().NegotiatedProtocol
	sess.rec.Resumed = sess.tc.ConnectionState().DidResume
	sess.in = &recordReader{r: sess.tc, buf: make([]byte, _maxRecord)}
	if sess.rec.ALPN == "h2" {
		serveH2(sess, p)
	} else {
		serveH1(sess, p)
	}
	sess.rec.Records = sess.in.sizes
}

// hear logs what a client that gets no answer sends, and when: the records it
// writes as it gives up.
func (s *server) hear(sess *session) {
	buf := make([]byte, _maxRecord)
	for {
		n, err := sess.raw.Read(buf)
		if n > 0 {
			fmt.Fprintf(s.log, "mute %s at %.0f ms: %d octets, %x\n", sess.rec.Remote, sess.since(), n, buf[:min(n, 16)])
			continue
		}
		fmt.Fprintf(s.log, "mute %s at %.0f ms: %v\n", sess.rec.Remote, sess.since(), err)
		sess.end("error", "mute")
		return
	}
}

// number counts a connection among its server name's on its port, in
// handshake order.
func (s *server) number(rec *transcript.HTTPConn) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen[recordKey(rec)]++
	return s.seen[recordKey(rec)]
}

func recordKey(rec *transcript.HTTPConn) string {
	name := rec.SNI
	if name == "" {
		name = "no-sni"
	}
	name = strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, name)
	return fmt.Sprintf("%s-%d", name, rec.Port)
}

// save writes rec under its final name only once it is whole, so a reader never
// sees part of one.
func (s *server) save(rec transcript.HTTPConn, n int) {
	file := filepath.Join(s.out, fmt.Sprintf("%s-%d.json", recordKey(&rec), n))
	b, err := json.MarshalIndent(rec, "", "\t")
	if err == nil {
		err = os.WriteFile(file+".tmp", append(b, '\n'), 0o644)
	}
	if err == nil {
		err = os.Rename(file+".tmp", file)
	}
	if err != nil {
		fmt.Fprintf(s.log, "%s: %v\n", file, err)
		return
	}
	fmt.Fprintf(s.log, "%s: %s from %s, %d frames, %d requests, close %s %s\n",
		filepath.Base(file), rec.ALPN, rec.Remote, len(rec.Frames), len(rec.Requests), rec.Close.How, rec.Close.Err)
}

// certificate returns a certificate for the hello's server name, signed by
// the lab CA, so any name a client dials verifies.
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
		return nil, fmt.Errorf("generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, &key.PublicKey, s.ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sign certificate for %s: %w", name, err)
	}
	c := &tls.Certificate{Certificate: [][]byte{der, s.ca.Certificate[0]}, PrivateKey: key}
	s.certs[name] = c
	return c, nil
}

// session is one accepted connection. Its HTTP/2 reader goroutine reads
// sent; everything else belongs to the goroutine serving the connection.
type session struct {
	ctx      context.Context
	raw      *rawConn
	tc       *tls.Conn
	in       *recordReader // reads tc
	accepted time.Time
	sent     atomic.Int64 // HTTP octets written
	last     float64      // when either side last sent a frame or message
	rec      *transcript.HTTPConn
}

func (s *session) since() float64 {
	return float64(time.Since(s.accepted).Microseconds()) / 1000
}

// write sends b in one TLS write and returns the octet count after it.
func (s *session) write(b []byte) (int64, error) {
	n, err := s.tc.Write(b)
	end := s.sent.Add(int64(n))
	s.last = s.since()
	return end, err
}

// hangUp ends the server's half of the connection, close_notify and FIN.
func (s *session) hangUp() {
	_ = s.tc.CloseWrite()
	if tcp, ok := s.raw.Conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	s.last = s.since()
}

func (s *session) end(how, detail string) {
	at := s.since()
	s.rec.Close = transcript.HTTPClose{How: how, Err: detail, At: at, Idle: at - s.last}
}

// endRead records how a read error ended the connection. Call it only once
// no read is in flight: it reads raw.eof.
func (s *session) endRead(err error) {
	switch cause := context.Cause(s.ctx); {
	case errors.Is(cause, _errCap):
		s.end("cap", "")
	case cause != nil:
		s.end("shutdown", "")
	case errors.Is(err, io.EOF) && s.raw.eof:
		s.end("fin", "")
	case errors.Is(err, io.EOF):
		s.end("close_notify", "")
	case errors.Is(err, syscall.ECONNRESET):
		s.end("reset", "")
	default:
		s.end("error", err.Error())
	}
}

// rawConn notes whether the TCP stream itself ended: crypto/tls reports
// io.EOF both for a close_notify and for a FIN between records.
type rawConn struct {
	net.Conn
	eof bool
}

func (c *rawConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if errors.Is(err, io.EOF) {
		c.eof = true
	}
	return n, err
}

// _maxRecord is the most plaintext a TLS record holds.
const _maxRecord = 1 << 14

// recordReader reads a TLS connection a record at a time and notes each
// record's size: crypto/tls returns at most one record's plaintext per Read,
// all of it when the buffer holds a record.
type recordReader struct {
	r       io.Reader
	buf     []byte // _maxRecord octets
	pending []byte
	err     error
	sizes   []int
}

func (r *recordReader) Read(b []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		n, err := r.r.Read(r.buf)
		r.pending, r.err = r.buf[:n], err
		if n > 0 {
			r.sizes = append(r.sizes, n)
		}
	}
	n := copy(b, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
