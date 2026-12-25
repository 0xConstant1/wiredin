package httpc

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
)

// leakCheck registers goleak first, so it runs after every other cleanup.
func leakCheck(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { goleak.VerifyNone(t) })
}

func preset(t *testing.T, name string, edit func(*wiredin.HTTPStack)) wiredin.Profile {
	t.Helper()
	p, err := wiredin.Preset(name)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&p.HTTP)
	}
	return p
}

func newClient(t *testing.T, p wiredin.Profile, opts ...Option) *Client {
	t.Helper()
	c, err := New(p, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func timeoutCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func get(t *testing.T, url string) *Request {
	t.Helper()
	req, err := NewRequest(http.MethodGet, url, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// do sends req and reads the whole body.
func do(t *testing.T, c *Client, req *Request) (*Response, string) {
	t.Helper()
	resp, err := c.Do(timeoutCtx(t), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

// eventually fails the test unless cond holds within a few seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// server is an httptest server that counts the connections it accepted and closed.
type server struct {
	*httptest.Server
	opened, closed atomic.Int32
}

// startServer serves h over plain HTTP, or over TLS when tlsMode is "h1" or "h2", where
// cfg, if set, is the server's TLS config.
func startServer(t *testing.T, tlsMode string, cfg *tls.Config, h http.HandlerFunc) *server {
	t.Helper()
	s := &server{Server: httptest.NewUnstartedServer(h)}
	s.TLS = cfg
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			s.opened.Add(1)
		case http.StateClosed, http.StateHijacked:
			s.closed.Add(1)
		}
	}
	switch tlsMode {
	case "":
		s.Start()
	case "h2":
		s.EnableHTTP2 = true
		s.StartTLS()
	default:
		s.StartTLS()
	}
	t.Cleanup(s.Close)
	return s
}

// trust returns the option that makes the client trust s's certificate, if it has one.
func (s *server) trust() Option {
	if s.Certificate() == nil {
		return WithTLSConfig(nil)
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return WithTLSConfig(&tls.Config{RootCAs: pool})
}

func echo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Method", r.Method)
	_, _ = io.Copy(w, r.Body)
}

// serveConns runs handle on each connection ln accepts. Cleanup closes the listener and
// every connection, and waits for the goroutines.
func serveConns(t *testing.T, ln net.Listener, handle func(n int, conn net.Conn)) {
	t.Helper()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns []net.Conn
	)
	wg.Go(func() {
		for n := 0; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Go(func() {
				defer conn.Close()
				handle(n, conn)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// h1Server answers requests over plain HTTP/1.1 with handle's raw response; an empty
// response closes the connection. It counts connections.
func h1Server(t *testing.T, handle func(conn, req int) string) (string, *atomic.Int32) {
	t.Helper()
	ln := listen(t)
	var conns atomic.Int32
	serveConns(t, ln, func(n int, conn net.Conn) {
		conns.Add(1)
		br := bufio.NewReader(conn)
		for i := 0; ; i++ {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			resp := handle(n, i)
			if resp == "" {
				return
			}
			if _, err := io.WriteString(conn, resp); err != nil {
				return
			}
		}
	})
	return "http://" + ln.Addr().String(), &conns
}

// selfSigned returns a server certificate for 127.0.0.1 and an option trusting it.
func selfSigned(t *testing.T) (tls.Certificate, Option) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		WithTLSConfig(&tls.Config{RootCAs: pool})
}

// serveOK answers every HTTP/1.1 request on conn with 200 and "h1".
func serveOK(conn net.Conn) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		if _, err := io.WriteString(conn,
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1"); err != nil {
			return
		}
	}
}

// h2Stream is a request stream an h2Server is answering.
type h2Stream struct {
	conn int // the connection's index, from 0
	id   uint32
	fr   *http2.Framer
	done <-chan struct{} // closed when the server stops reading the connection
	drop func()          // closes the connection without a frame
	// fields is the request's decoded header list, pseudo-fields first, in wire order.
	fields []hpack.HeaderField
}

// respond answers the stream with 200 and body.
func (s h2Stream) respond(body string) {
	var buf []byte
	enc := hpack.NewEncoder(sliceWriter{&buf})
	_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	_ = s.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: s.id, BlockFragment: buf, EndHeaders: true,
	})
	_ = s.fr.WriteData(s.id, true, []byte(body))
}

func http2ErrCode(c ErrCode) http2.ErrCode { return http2.ErrCode(c) }

type sliceWriter struct{ b *[]byte }

func (w sliceWriter) Write(p []byte) (int, error) {
	*w.b = append(*w.b, p...)
	return len(p), nil
}

// h2Server is an HTTP/2 server over TLS that hands each request's HEADERS to onHeaders,
// which answers from the read loop. It acks SETTINGS and PING, and answers a connection that
// negotiates http/1.1 as an HTTP/1.1 server. It returns the URL and the number of connections
// accepted.
func h2Server(t *testing.T, onHeaders func(h2Stream)) (string, Option, *atomic.Int32) {
	t.Helper()
	cert, trust := selfSigned(t)
	ln := listen(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	var conns atomic.Int32
	serveConns(t, ln, func(n int, raw net.Conn) {
		conns.Add(1)
		done := make(chan struct{})
		defer close(done)
		conn := tls.Server(raw, cfg)
		defer conn.Close()
		if conn.Handshake() == nil && conn.ConnectionState().NegotiatedProtocol == "http/1.1" {
			serveOK(conn)
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
			return
		}
		fr := http2.NewFramer(conn, conn)
		dec := hpack.NewDecoder(4096, nil)
		if fr.WriteSettings() != nil {
			return
		}
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = fr.WriteSettingsAck()
				}
			case *http2.PingFrame:
				if !f.IsAck() {
					_ = fr.WritePing(true, f.Data)
				}
			case *http2.HeadersFrame:
				fields, err := dec.DecodeFull(f.HeaderBlockFragment())
				if err != nil {
					return
				}
				onHeaders(h2Stream{
					conn: n, id: f.StreamID, fr: fr, done: done, drop: func() { raw.Close() },
					fields: fields,
				})
			}
		}
	})
	return "https://" + ln.Addr().String(), trust, &conns
}

// hellos records the ALPN protocols of each ClientHello a TLS server receives.
type hellos struct {
	mu     sync.Mutex
	protos [][]string
}

func (h *hellos) record(hi *tls.ClientHelloInfo) (*tls.Config, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.protos = append(h.protos, slices.Clone(hi.SupportedProtos))
	return nil, nil
}

func (h *hellos) get() [][]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.protos)
}
