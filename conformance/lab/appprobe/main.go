// Command appprobe is a Newznab indexer and a news server that records what an app sends it:
// one JSON file per connection (Conn), with the ClientHello, each request head or HTTP/2 frame,
// and when and how the connection ended.
//
//	appprobe -ca-cert certs/ca.pem -ca-key certs/ca.key -out results/apps/prowlarr
//
// Port 443 speaks TLS, with h2 for a server name that starts with "h2", port 80 is in the
// clear, and port 563 is NNTP over TLS. A path that starts with /to/ redirects to the rest of it,
// and /away/ to that on the host h2.lab. /gone answers 404 and /busy 503, and the probe closes
// two seconds after its answer to a path under /late/, where it would at once. After a path under
// /mute/ it does not close for 90 seconds, whatever the client does. Anything else is
// answered as the indexer: capabilities, a search's results, or an NZB. A server name that starts
// with "bad" gets a certificate that signs itself.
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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Conn is one connection of the app.
type Conn struct {
	ID      int     `json:"id"`
	Port    int     `json:"port"`
	AtMS    int64   `json:"at_ms"` // when it opened, since the probe started
	SNI     string  `json:"sni,omitempty"`
	Hello   string  `json:"hello,omitempty"` // its record, in hex
	ALPN    string  `json:"alpn,omitempty"`
	TLS     string  `json:"tls,omitempty"`
	Resumed bool    `json:"resumed,omitempty"`
	Events  []Event `json:"events"`
	Records []int   `json:"records"` // octets each read brought, at most a TLS record's
	End     string  `json:"end"`
	Tail    int     `json:"tail"`   // octets the client wrote after the last record, as an alert
	EndMS   int64   `json:"end_ms"` // since it opened
}

// Event is a request head, an NNTP command or an HTTP/2 frame.
type Event struct {
	AtMS int64  `json:"at_ms"` // since the connection opened
	Text string `json:"text"`
	Hex  string `json:"hex,omitempty"` // an HTTP/2 frame's payload
}

type server struct {
	ca    tls.Certificate
	out   string
	start time.Time

	mu    sync.Mutex
	conns int
	leafs map[string]*tls.Certificate
}

func main() {
	log.SetFlags(0)
	caCert := flag.String("ca-cert", "", "the CA certificate that signs the probe's")
	caKey := flag.String("ca-key", "", "the CA's private key")
	out := flag.String("out", "out", "directory for the connection records")
	flag.Parse()
	if err := run(*caCert, *caKey, *out); err != nil {
		log.Fatal("appprobe: ", err)
	}
}

func run(caCert, caKey, out string) error {
	ca, err := tls.LoadX509KeyPair(caCert, caKey)
	if err != nil {
		return fmt.Errorf("load CA: %w", err)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	s := &server{ca: ca, out: out, start: time.Now(), leafs: map[string]*tls.Certificate{}}
	failed := make(chan error)
	for _, port := range []int{80, 443, 563} {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return err
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					failed <- err
					return
				}
				go s.handle(c, port)
			}
		}()
	}
	log.Print("ready")
	return <-failed
}

// tap is a connection whose reads are recorded.
type tap struct {
	net.Conn
	rec   *Conn
	start time.Time
	raw   *helloConn // nil in the clear
	last  int        // of raw's octets, when the last record was read
}

func (t *tap) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		if t.raw != nil {
			t.last = t.raw.read
		}
		t.rec.Records = append(t.rec.Records, n)
	}
	return n, err
}

func (t *tap) note(text string, payload []byte) {
	t.rec.Events = append(t.rec.Events, Event{
		AtMS: time.Since(t.start).Milliseconds(), Text: text, Hex: hex.EncodeToString(payload),
	})
}

// helloConn keeps the client's first record.
type helloConn struct {
	net.Conn
	b    []byte
	read int // octets so far
}

func (h *helloConn) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	h.read += n
	if len(h.b) < 5 || len(h.b) < h.want() {
		h.b = append(h.b, p[:n]...)
	}
	return n, err
}

func (h *helloConn) want() int { return 5 + int(binary.BigEndian.Uint16(h.b[3:])) }

func (h *helloConn) hello() string {
	if len(h.b) < 5 {
		return hex.EncodeToString(h.b)
	}
	return hex.EncodeToString(h.b[:min(len(h.b), h.want())])
}

func (s *server) handle(raw net.Conn, port int) {
	defer raw.Close()
	s.mu.Lock()
	s.conns++
	rec := &Conn{ID: s.conns, Port: port, AtMS: time.Since(s.start).Milliseconds()}
	s.mu.Unlock()
	t := &tap{Conn: raw, rec: rec, start: time.Now()}
	err := s.serve(t, raw, port)
	if t.raw != nil {
		rec.Tail = t.raw.read - t.last
	}
	rec.End, rec.EndMS = fmt.Sprint(err), time.Since(t.start).Milliseconds()
	b, err := json.MarshalIndent(rec, "", "\t")
	if err == nil {
		err = os.WriteFile(filepath.Join(s.out, fmt.Sprintf("%03d.json", rec.ID)), b, 0o644)
	}
	if err != nil {
		log.Print("record: ", err)
	}
	log.Printf("%d#%d sni=%s alpn=%s resumed=%v events=%d tail=%d %dms %s", port, rec.ID, rec.SNI,
		rec.ALPN, rec.Resumed, len(rec.Events), rec.Tail, rec.EndMS, rec.End)
}

func (s *server) serve(t *tap, raw net.Conn, port int) error {
	if port == 80 {
		return t.h1("http")
	}
	hc := &helloConn{Conn: raw}
	tc := tls.Server(hc, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			t.rec.SNI = h.ServerName
			protos := []string{"http/1.1"}
			if port == 443 && strings.HasPrefix(h.ServerName, "h2") {
				protos = []string{"h2", "http/1.1"}
			}
			c := &tls.Config{NextProtos: protos, GetCertificate: s.leaf}
			c.SetSessionTicketKeys([][32]byte{{7}})
			return c, nil
		},
		GetCertificate: s.leaf,
	})
	err := tc.Handshake()
	t.rec.Hello = hc.hello()
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	st := tc.ConnectionState()
	t.rec.TLS, t.rec.ALPN = tls.VersionName(st.Version), st.NegotiatedProtocol
	t.rec.Resumed = st.DidResume
	t.Conn, t.raw, t.last = tc, hc, hc.read
	switch {
	case port == 563:
		return t.nntp()
	case st.NegotiatedProtocol == "h2":
		return t.h2()
	}
	return t.h1("https")
}

func (s *server) leaf(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := h.ServerName
	if name == "" {
		name = "probe.lab"
	}
	if c := s.leafs[name]; c != nil {
		return c, nil
	}
	parent, err := x509.ParseCertificate(s.ca.Certificate[0])
	if err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(0, 0, 7), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var signer any = s.ca.PrivateKey
	if strings.HasPrefix(name, "bad") {
		parent, signer = tmpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	s.leafs[name] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	return s.leafs[name], nil
}

func (t *tap) h1(scheme string) error {
	br := bufio.NewReaderSize(t, 64<<10)
	for {
		var head strings.Builder
		for !strings.HasSuffix(head.String(), "\r\n\r\n") {
			line, err := br.ReadString('\n')
			head.WriteString(line)
			if err != nil {
				if head.Len() > 0 {
					t.note("cut short: "+head.String(), nil)
				}
				return err
			}
		}
		t.note(head.String(), nil)
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head.String())))
		if err != nil {
			return err
		}
		if req.ContentLength > 0 {
			body := make([]byte, req.ContentLength)
			if _, err := io.ReadFull(br, body); err != nil {
				return err
			}
			t.note("body", body)
		}
		status, extra, kind, body := answer(req.URL, scheme+"://"+req.Host)
		keep := req.ProtoAtLeast(1, 1) && !strings.EqualFold(req.Header.Get("Connection"), "close")
		connection := "keep-alive"
		if !keep {
			connection = "close"
		}
		fmt.Fprintf(t, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n"+
			"Set-Cookie: lab=1; Path=/\r\nConnection: %s\r\n%s\r\n%s", status, http.StatusText(status),
			kind, len(body), connection, extra, body)
		if !keep {
			if strings.HasPrefix(req.URL.Path, "/mute/") {
				time.Sleep(90 * time.Second)
			}
			if strings.HasPrefix(req.URL.Path, "/late/") {
				_ = t.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := br.ReadByte(); !errors.Is(err, os.ErrDeadlineExceeded) {
					return fmt.Errorf("before the probe closed: %w", err)
				}
			}
			return t.drain(br)
		}
	}
}

// drain ends the probe's side and waits for the client's end.
func (t *tap) drain(br *bufio.Reader) error {
	if c, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		if err := c.CloseWrite(); err != nil {
			return err
		}
	}
	_ = t.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := br.ReadByte()
	return fmt.Errorf("after the probe closed: %w", err)
}

func (t *tap) h2() error {
	br := bufio.NewReader(t)
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil {
		return err
	}
	// Two framers, as the raw payload of a frame is what the client's encoder wrote.
	fr := http2.NewFramer(t, br)
	dec := hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}); err != nil {
		return err
	}
	var out bytes.Buffer
	enc := hpack.NewEncoder(&out)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			t.note(fmt.Sprint(f), nil)
			if !f.IsAck() {
				err = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			t.note(fmt.Sprint(f.Header()), f.Data[:])
			if !f.IsAck() {
				err = fr.WritePing(true, f.Data)
			}
		case *http2.WindowUpdateFrame:
			t.note(fmt.Sprintf("%v increment=%d", f.Header(), f.Increment), nil)
		case *http2.GoAwayFrame:
			t.note(fmt.Sprintf("%v last=%d code=%v debug=%q", f.Header(), f.LastStreamID, f.ErrCode,
				f.DebugData()), nil)
		case *http2.RSTStreamFrame:
			t.note(fmt.Sprintf("%v code=%v", f.Header(), f.ErrCode), nil)
		case *http2.HeadersFrame:
			fields, derr := dec.DecodeFull(f.HeaderBlockFragment())
			if derr != nil {
				return derr
			}
			var text strings.Builder
			fmt.Fprintf(&text, "%v priority=%+v\n", f.Header(), f.Priority)
			pseudo := map[string]string{}
			for _, h := range fields {
				fmt.Fprintf(&text, "%s: %s\n", h.Name, h.Value)
				pseudo[h.Name] = h.Value
			}
			t.note(text.String(), f.HeaderBlockFragment())
			u, perr := url.ParseRequestURI(pseudo[":path"])
			if perr != nil {
				return perr
			}
			status, extra, kind, body := answer(u, "https://"+pseudo[":authority"])
			out.Reset()
			reply := []hpack.HeaderField{
				{Name: ":status", Value: fmt.Sprint(status)}, {Name: "content-type", Value: kind},
				{Name: "content-length", Value: fmt.Sprint(len(body))},
				{Name: "set-cookie", Value: "lab=1; Path=/"},
			}
			if name, value, ok := strings.Cut(strings.TrimSpace(extra), ": "); ok {
				reply = append(reply, hpack.HeaderField{Name: strings.ToLower(name), Value: value})
			}
			for _, h := range reply {
				if err := enc.WriteField(h); err != nil {
					return err
				}
			}
			err = errors.Join(fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID: f.StreamID, BlockFragment: out.Bytes(), EndHeaders: true,
			}), fr.WriteData(f.StreamID, true, []byte(body)))
		default:
			t.note(fmt.Sprint(f.Header()), nil)
		}
		if err != nil {
			return err
		}
	}
}

func (t *tap) nntp() error {
	fmt.Fprint(t, "200 lab ready\r\n")
	br := bufio.NewReader(t)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		t.note(line, nil)
		reply := "430 no such article"
		switch cmd := strings.ToUpper(line); {
		case strings.HasPrefix(cmd, "AUTHINFO USER"):
			reply = "381 more"
		case strings.HasPrefix(cmd, "AUTHINFO PASS"):
			reply = "281 ok"
		case strings.HasPrefix(cmd, "GROUP"):
			reply = "211 1 1 1 alt.binaries.lab"
		case strings.HasPrefix(cmd, "MODE"):
			reply = "200 ok"
		case strings.HasPrefix(cmd, "QUIT"):
			fmt.Fprint(t, "205 bye\r\n")
			return t.drain(br)
		}
		fmt.Fprint(t, reply+"\r\n")
	}
}

const _caps = `<?xml version="1.0" encoding="UTF-8"?>
<caps><server version="1.0" title="lab"/><limits max="100" default="100"/>
<searching><search available="yes" supportedParams="q"/>
<tv-search available="yes" supportedParams="q,season,ep,tvdbid"/>
<movie-search available="yes" supportedParams="q,imdbid"/></searching>
<categories><category id="2000" name="Movies"><subcat id="2040" name="HD"/></category>
<category id="5000" name="TV"><subcat id="5040" name="HD"/></category></categories></caps>`

const _nzb = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nzb PUBLIC "-//newzBin//DTD NZB 1.1//EN" "http://www.newzbin.com/DTD/nzb/nzb-1.1.dtd">
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"><file poster="lab@lab" date="1798600000"
 subject="&quot;lab.bin&quot; yEnc (1/1)"><groups><group>alt.binaries.lab</group></groups>
<segments><segment bytes="1000" number="1">one@lab</segment></segments></file></nzb>`

// answer is the indexer's answer to u, asked of base: an extra header line, a type and a body.
func answer(u *url.URL, base string) (status int, extra, kind, body string) {
	q := u.Query()
	switch {
	case strings.HasPrefix(u.Path, "/to/"):
		return http.StatusFound, "Location: " + base + strings.TrimPrefix(u.RequestURI(), "/to") + "\r\n",
			"text/plain", "moved"
	case strings.HasPrefix(u.Path, "/away/"):
		return http.StatusFound, "Location: https://h2.lab" +
			strings.TrimPrefix(u.RequestURI(), "/away") + "\r\n", "text/plain", "moved"
	case u.Path == "/gone":
		return http.StatusNotFound, "", "text/plain", "gone"
	case u.Path == "/busy":
		return http.StatusServiceUnavailable, "", "text/plain", "busy"
	case q.Get("t") == "caps":
		return http.StatusOK, "", "application/xml", _caps
	case q.Get("t") == "get" || strings.Contains(u.Path, "getnzb"):
		return http.StatusOK, "Content-Disposition: attachment; filename=\"lab.nzb\"\r\n",
			"application/x-nzb", _nzb
	}
	return http.StatusOK, "", "application/rss+xml", feed(base, q)
}

func feed(base string, q url.Values) string {
	title := "Lab.Release.2026.1080p.WEB.H264-LAB"
	if s := q.Get("q"); s != "" {
		title = strings.ReplaceAll(s, " ", ".") + ".2026.1080p.WEB.H264-LAB"
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
<channel><title>lab</title><newznab:response offset="0" total="2"/>`)
	for i := range 2 {
		link := fmt.Sprintf("%s/getnzb/%d.nzb", base, i)
		fmt.Fprintf(&b, `<item><title>%s%d</title><guid isPermaLink="true">%s/details/%d</guid>
<link>%s</link><pubDate>%s</pubDate><category>TV</category>
<enclosure url="%s" length="1000000000" type="application/x-nzb"/>
<newznab:attr name="category" value="5040"/><newznab:attr name="size" value="1000000000"/></item>`,
			title, i, base, i, link, time.Now().Add(-time.Hour).UTC().Format(time.RFC1123Z), link)
	}
	b.WriteString("</channel></rss>")
	return b.String()
}
