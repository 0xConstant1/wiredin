// Command wsprobe records how a client opens, uses and closes WebSockets. It writes one line
// per event of a connection to stdout: the hello's ALPN and extensions, each request head as
// it came, each HTTP/2 frame, each WebSocket frame with the TLS record it came in, and how the
// connection ended.
//
//	wsprobe -ca-cert certs/ca.pem -ca-key certs/ca.key
//
// Port 9443 speaks h2 and http/1.1. Port 9444 does too, and its h2 takes WebSockets
// (SETTINGS_ENABLE_CONNECT_PROTOCOL, RFC 8441). Port 9445 is http/1.1 in the clear, port 9446
// http/1.1 over TLS 1.2, port 9447 as 9445. Without -ca-cert it makes a CA and writes it to
// -out-ca.
//
// A device opens http://<address>:9445/device, whose page runs the scripts by itself and then
// leads to the ports with TLS. -address puts that address in the certificates. /device?last asks
// only about redirects, headers over http and WebSockets after /goaway, whose HTTP/2 connection
// ends once it answered.
//
// The path picks what the server does: see _scripts.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const _page = "<!doctype html><title>lab</title>"

//go:embed device.html
var _device string

func page(path string) string {
	if path, _, _ = strings.Cut(path, "?"); path == "/device" {
		return _device
	}
	return _page
}

// _address is the device's name for the probe, or nil.
var _address net.IP

func main() {
	caCert := flag.String("ca-cert", "", "the CA certificate that signs the probe's")
	caKey := flag.String("ca-key", "", "the CA's private key")
	outCA := flag.String("out-ca", "", "where to write a CA made for this run")
	address := flag.String("address", "", "the IP address devices reach the probe by")
	flag.Parse()
	if _address = net.ParseIP(*address); *address != "" && _address == nil {
		log.Fatalf("wsprobe: %q is not an IP address", *address)
	}
	ca, err := loadCA(*caCert, *caKey, *outCA)
	if err != nil {
		log.Fatal("wsprobe: ", err)
	}
	log.SetFlags(0)
	log.SetOutput(os.Stdout)
	for _, p := range []port{
		{num: 9443, protos: []string{"h2", "http/1.1"}},
		{num: 9444, protos: []string{"h2", "http/1.1"}, connect: true},
		{num: 9445},
		{num: 9446, protos: []string{"http/1.1"}, max: tls.VersionTLS12},
		{num: 9447},
	} {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p.num))
		if err != nil {
			log.Fatal("wsprobe: ", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					log.Fatal("wsprobe: ", err)
				}
				go p.handle(c, ca)
			}
		}()
	}
	log.Print("ready")
	select {}
}

func loadCA(cert, key, out string) (tls.Certificate, error) {
	if cert != "" {
		return tls.LoadX509KeyPair(cert, key)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wsprobe CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 7),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, os.WriteFile(out, p, 0o644)
}

type port struct {
	num     int
	protos  []string // nil: in the clear
	connect bool
	max     uint16
}

var (
	_conns   atomic.Int64
	_ticket  = [32]byte{7}
	_certsMu sync.Mutex
	_certs   = map[string]*tls.Certificate{}
)

// leaf returns a certificate for name, or for the device's address when a client names none. It
// is made as httpprobe's is, whose warning Safari let a person accept.
func leaf(ca tls.Certificate, name string) (*tls.Certificate, error) {
	if name == "" && _address != nil {
		name = _address.String()
	}
	_certsMu.Lock()
	defer _certsMu.Unlock()
	if c := _certs[name]; c != nil {
		return c, nil
	}
	parent, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 30),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else if name != "" {
		t.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, &k.PublicKey, ca.PrivateKey)
	if err != nil {
		return nil, err
	}
	_certs[name] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	return _certs[name], nil
}

// conn is one client connection. Each Read of c returns the octets of at most one TLS record.
type conn struct {
	c     net.Conn
	id    int64
	port  int
	start time.Time
	rec   atomic.Int64 // reads so far
}

func (c *conn) logf(format string, args ...any) {
	log.Printf("%d#%d %6dms %s", c.port, c.id, time.Since(c.start).Milliseconds(),
		fmt.Sprintf(format, args...))
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.c.Read(p)
	if n > 0 {
		c.logf("  record %d: %d octets", c.rec.Add(1), n)
	}
	return n, err
}

func (c *conn) Write(p []byte) (int, error) { return c.c.Write(p) }

// helloConn keeps the record of the client's first flight, its ClientHello.
type helloConn struct {
	net.Conn
	b    []byte
	done bool
}

func (h *helloConn) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	if !h.done {
		h.b = append(h.b, p[:n]...)
		if len(h.b) >= 5 {
			if want := 5 + int(binary.BigEndian.Uint16(h.b[3:])); len(h.b) >= want {
				h.b, h.done = h.b[:want], true
			}
		}
	}
	return n, err
}

func (p port) handle(raw net.Conn, ca tls.Certificate) {
	c := &conn{c: raw, id: _conns.Add(1), port: p.num, start: time.Now()}
	defer raw.Close()
	proto := "http/1.1"
	if p.protos != nil {
		cfg := &tls.Config{
			NextProtos: p.protos, MaxVersion: p.max,
			GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
				c.logf("hello alpn=%v extensions=%d", hi.SupportedProtos, hi.Extensions)
				return nil, nil
			},
			GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return leaf(ca, hi.ServerName)
			},
		}
		cfg.SetSessionTicketKeys([][32]byte{_ticket})
		tee := &helloConn{Conn: raw}
		tc := tls.Server(tee, cfg)
		err := tc.Handshake()
		c.logf("hello bytes %x", tee.b)
		if err != nil {
			c.logf("handshake: %v", err)
			return
		}
		st := tc.ConnectionState()
		c.logf("tls %s alpn=%q resumed=%v", tls.VersionName(st.Version), st.NegotiatedProtocol,
			st.DidResume)
		c.c, proto = tc, st.NegotiatedProtocol
	}
	var err error
	if proto == "h2" {
		err = c.h2(p.connect)
	} else {
		err = c.h1()
	}
	c.logf("end: %v", err)
}

func (c *conn) h1() error {
	br := bufio.NewReaderSize(c, 64<<10)
	for {
		var head strings.Builder
		for {
			line, err := br.ReadString('\n')
			head.WriteString(line)
			if err != nil {
				return err
			}
			if line == "\r\n" {
				break
			}
		}
		c.logf("head:\n%s", strings.TrimRight(head.String(), "\r\n"))
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head.String())))
		if err != nil {
			return err
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			if req.ContentLength > 0 {
				if _, err := io.CopyN(io.Discard, br, req.ContentLength); err != nil {
					return err
				}
			}
			body := page(req.URL.Path)
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"+
				"Content-Length: %d\r\n\r\n%s", len(body), body)
			continue
		}
		s := script(req.URL.Path, req.Host)
		if s.status != 0 {
			fmt.Fprintf(c, "HTTP/1.1 %d No\r\nContent-Length: 2\r\n%s\r\nno", s.status, s.extra)
			continue
		}
		time.Sleep(s.delay)
		sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") +
			"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		if s.badAccept {
			accept = "AAAA" + accept[4:]
		}
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"+
			"Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n%s\r\n", accept, s.extra)
		return c.ws(br, c, s)
	}
}

// h2 answers GETs with the page and, when connect is set, WebSockets. It serves streams from
// one goroutine but for the WebSockets, which take their DATA from a pipe.
func (c *conn) h2(connect bool) error {
	br := bufio.NewReader(c)
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil {
		return err
	}
	fr := http2.NewFramer(c, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var mu sync.Mutex // guards writes
	set := []http2.Setting{{ID: http2.SettingMaxConcurrentStreams, Val: 100}}
	if connect {
		set = append(set, http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
	}
	if err := fr.WriteSettings(set...); err != nil {
		return err
	}
	head := func(id uint32, end bool, kv ...string) error {
		var b bytes.Buffer
		enc := hpack.NewEncoder(&b)
		for i := 0; i < len(kv); i += 2 {
			enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
		}
		return fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: b.Bytes(),
			EndHeaders: true, EndStream: end})
	}
	pipes := map[uint32]*io.PipeWriter{}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			for _, p := range pipes {
				p.CloseWithError(err)
			}
			return err
		}
		id := f.Header().StreamID
		switch f := f.(type) {
		case *http2.SettingsFrame:
			c.logf("%v", f)
			if !f.IsAck() {
				mu.Lock()
				err = fr.WriteSettingsAck()
				mu.Unlock()
			}
		case *http2.PingFrame:
			c.logf("%v", f.Header())
			if !f.IsAck() {
				mu.Lock()
				err = fr.WritePing(true, f.Data)
				mu.Unlock()
			}
		case *http2.MetaHeadersFrame:
			var b strings.Builder
			for _, h := range f.Fields {
				fmt.Fprintf(&b, "\n%s: %s", h.Name, h.Value)
			}
			c.logf("%v priority=%+v%s", f.Header(), f.Priority, b.String())
			if f.PseudoValue("method") != "CONNECT" {
				mu.Lock()
				err = errors.Join(head(id, false, ":status", "200", "content-type", "text/html; charset=utf-8"),
					fr.WriteData(id, true, []byte(page(f.PseudoValue("path")))))
				if f.PseudoValue("path") == "/goaway" && err == nil {
					// The client's next request, or WebSocket, finds no connection open.
					fr.WriteGoAway(id, http2.ErrCodeNo, nil)
					time.Sleep(100 * time.Millisecond)
					err = errors.New("ended by /goaway")
				}
				mu.Unlock()
				break
			}
			s := script(f.PseudoValue("path"), f.PseudoValue("authority"))
			kv := []string{":status", "200"}
			if s.status != 0 {
				kv[1] = fmt.Sprint(s.status)
			}
			if k, v, ok := strings.Cut(strings.TrimSpace(s.extra), ": "); ok {
				kv = append(kv, strings.ToLower(k), v)
			}
			mu.Lock()
			if s.status != 0 {
				err = head(id, true, kv...)
				mu.Unlock()
				break
			}
			err = head(id, false, kv...)
			mu.Unlock()
			pr, pw := io.Pipe()
			pipes[id] = pw
			go func() {
				w := &dataWriter{fr: fr, mu: &mu, id: id}
				err := c.ws(bufio.NewReader(pr), w, s)
				pr.CloseWithError(errors.New("gone")) // later DATA is only logged
				c.logf("stream %d ended: %v", id, err)
				mu.Lock()
				defer mu.Unlock()
				if s.end == endReset {
					fr.WriteRSTStream(id, http2.ErrCodeCancel)
				} else {
					fr.WriteData(id, true, nil)
				}
			}()
		case *http2.DataFrame:
			c.logf("%v", f.Header())
			if n := len(f.Data()); n > 0 {
				mu.Lock()
				err = errors.Join(fr.WriteWindowUpdate(0, uint32(n)),
					fr.WriteWindowUpdate(id, uint32(n)))
				mu.Unlock()
			}
			if pw := pipes[id]; pw != nil {
				pw.Write(f.Data())
				if f.StreamEnded() {
					pw.Close()
				}
			}
		case *http2.RSTStreamFrame:
			c.logf("%v %v", f.Header(), f.ErrCode)
			if pw := pipes[id]; pw != nil {
				pw.CloseWithError(errors.New("stream reset"))
			}
		default:
			c.logf("%v", f)
		}
		if err != nil {
			return err
		}
	}
}

type dataWriter struct {
	fr *http2.Framer
	mu *sync.Mutex
	id uint32
}

func (w *dataWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for q := p; len(q) > 0; {
		n := min(len(q), 16<<10)
		if err := w.fr.WriteData(w.id, false, q[:n]); err != nil {
			return 0, err
		}
		q = q[n:]
	}
	return len(p), nil
}

// How the server ends a WebSocket.
const (
	endEcho  = iota // answers the client's Close and closes
	endMute         // never answers a Close
	endReset        // drops the connection once first went out
	endLate         // answers the client's Close, and leaves the closing to the client
)

// serverScript is what the server does with a WebSocket.
type serverScript struct {
	status    int    // refuses the handshake with it
	extra     string // further handshake header lines
	badAccept bool
	first     []byte        // sent once open
	delay     time.Duration // before the answer, over HTTP/1.1
	end       int
}

func frame(b0 byte, payload []byte) []byte {
	b := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		b = append(b, byte(n))
	case n < 1<<16:
		b = binary.BigEndian.AppendUint16(append(b, 126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, 127), uint64(n))
	}
	return append(b, payload...)
}

const _deflate = "Sec-WebSocket-Extensions: permessage-deflate"

// _scripts are the paths under /ws/.
var _scripts = map[string]serverScript{
	"echo":       {},
	"proto":      {extra: "Sec-WebSocket-Protocol: chat\r\n"},
	"badproto":   {extra: "Sec-WebSocket-Protocol: other\r\n"},
	"deflate":    {extra: _deflate + "\r\n"},
	"nocontext":  {extra: _deflate + "; client_no_context_takeover; server_no_context_takeover\r\n"},
	"bits":       {extra: _deflate + "; client_max_window_bits=10; server_max_window_bits=10\r\n"},
	"badext":     {extra: "Sec-WebSocket-Extensions: x-other\r\n"},
	"badaccept":  {badAccept: true},
	"refuse":     {status: 403},
	"auth":       {status: 401, extra: "WWW-Authenticate: Basic realm=\"lab\"\r\n"},
	"redirect":   {status: 302, extra: "Location: /ws/echo\r\n"},
	"ping":       {first: frame(0x89, []byte("lab"))},
	"close":      {first: frame(0x88, append([]byte{3, 232}, "bye"...))},
	"closeempty": {first: frame(0x88, nil)},
	"close1001":  {first: frame(0x88, []byte{3, 233})},
	"frag": {first: append(append(frame(0x01, []byte("a")), frame(0x89, []byte("mid"))...),
		frame(0x80, []byte("b"))...)},
	"drop":      {end: endReset},
	"mute":      {end: endMute},
	"late":      {end: endLate},
	"masked":    {first: []byte{0x81, 0x81, 1, 2, 3, 4, 'a' ^ 1}},
	"rsv":       {first: frame(0xc1, []byte("a"))},
	"opcode":    {first: frame(0x83, []byte("a"))},
	"utf8":      {first: frame(0x81, []byte{0xff})},
	"longping":  {first: frame(0x89, make([]byte, 126))},
	"fragping":  {first: frame(0x09, []byte("a"))},
	"orphan":    {first: frame(0x80, []byte("a"))},
	"nested":    {first: append(frame(0x01, []byte("a")), frame(0x81, []byte("b"))...)},
	"badcode":   {first: frame(0x88, []byte{3, 237})},
	"shortcode": {first: frame(0x88, []byte{3})},
	"longlen":   {first: []byte{0x81, 126, 0, 1, 'a'}},
	"pings": {first: slices.Concat(frame(0x89, []byte("1")), frame(0x89, []byte("2")),
		frame(0x89, []byte("3")))},
	// The message breaks UTF-8 at its start, and its other 99 octets never come.
	"utf8cut": {first: []byte{0x01, 100, 0xff}},
	// "Hello" twice, the first in a block with BFINAL (RFC 7692 7.2.1).
	"bfinal": {extra: _deflate + "\r\n",
		first: frame(0xc1, []byte("\xf3\x48\xcd\xc9\xc9\x07\x00\xf2\x48\xcd\xc9\xc9\x07\x00"))},
	"slow": {delay: time.Second},
}

// script returns what path asks for of the server at host. /ws/code/<n> closes with code n.
// /ws/to/<status>/<n> redirects n times, then echoes. /ws/away/<scheme>/<port> redirects to that
// port's echo.
func script(path, host string) serverScript {
	if hop, ok := strings.CutPrefix(path, "/ws/to/"); ok {
		status, left, _ := strings.Cut(hop, "/")
		code, err := strconv.Atoi(status)
		n, err2 := strconv.Atoi(left)
		switch {
		case err != nil || err2 != nil || code/100 != 3:
			return serverScript{status: 404}
		case n == 0:
			return serverScript{}
		}
		return serverScript{status: code, extra: fmt.Sprintf("Location: /ws/to/%d/%d\r\n", code, n-1)}
	}
	if to, ok := strings.CutPrefix(path, "/ws/away/"); ok {
		scheme, port, _ := strings.Cut(to, "/")
		name, _, _ := net.SplitHostPort(host)
		return serverScript{status: http.StatusFound,
			extra: fmt.Sprintf("Location: %s://%s:%s/ws/echo\r\n", scheme, name, port)}
	}
	if n, err := strconv.ParseUint(strings.TrimPrefix(path, "/ws/code/"), 10, 16); err == nil {
		return serverScript{first: frame(0x88, append(binary.BigEndian.AppendUint16(nil, uint16(n)), "why"...))}
	}
	s, ok := _scripts[strings.TrimPrefix(path, "/ws/")]
	if !ok {
		return serverScript{status: 404}
	}
	return s
}

// ws logs the client's frames and echoes its messages, as s says.
func (c *conn) ws(br *bufio.Reader, w io.Writer, s serverScript) error {
	if len(s.first) > 0 {
		if _, err := w.Write(s.first); err != nil {
			return err
		}
	}
	if s.end == endReset {
		time.Sleep(200 * time.Millisecond)
		return errors.New("dropped by the server")
	}
	c.c.SetReadDeadline(time.Now().Add(100 * time.Second))
	for {
		var h [14]byte
		if _, err := io.ReadFull(br, h[:2]); err != nil {
			return err
		}
		n := uint64(h[1] & 0x7f)
		lenOctets := 0
		switch n {
		case 126:
			lenOctets = 2
		case 127:
			lenOctets = 8
		}
		if _, err := io.ReadFull(br, h[2:2+lenOctets]); err != nil {
			return err
		}
		if lenOctets > 0 {
			n = 0
			for _, b := range h[2 : 2+lenOctets] {
				n = n<<8 | uint64(b)
			}
		}
		var mask [4]byte
		masked := h[1]&0x80 != 0
		if masked {
			if _, err := io.ReadFull(br, mask[:]); err != nil {
				return err
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(br, p); err != nil {
			return err
		}
		for i := range p {
			p[i] ^= mask[i%4]
		}
		c.logf("ws op=%x fin=%v rsv=%d masked=%v zeromask=%v lenoctets=%d len=%d record=%d %.60q",
			h[0]&0xf, h[0]&0x80 != 0, h[0]>>4&7, masked, mask == [4]byte{}, lenOctets, n,
			c.rec.Load(), p[:min(len(p), 48)])
		switch h[0] & 0xf {
		case 8:
			switch s.end {
			case endMute:
				continue
			case endLate, endEcho:
				if len(s.first) == 0 || s.first[0] != 0x88 {
					if _, err := w.Write(frame(0x88, p)); err != nil {
						return err
					}
				}
				if s.end == endLate {
					continue
				}
			}
			return errors.New("closed by the server after a Close")
		case 9:
			w.Write(frame(0x8a, p))
		case 0, 1, 2:
			w.Write(frame(h[0], p))
		}
	}
}
