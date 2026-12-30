package httpc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
)

// wsServer is a WebSocket server over HTTP/1.1 and, on h2, over extended CONNECT. It echoes
// each frame, a Close included, but answers the text "fault" with a frame that breaks the
// protocol, and records what it saw.
type wsServer struct {
	// answer changes the head of the answer over HTTP/1.1, or nil.
	answer func(head string) string
	noTLS  bool
	h2     bool // the server takes h2, and enables extended CONNECT

	mu     sync.Mutex
	hellos [][]string // the ALPN protocols of each hello; nil: no extension
	heads  []string   // of the upgrade requests over HTTP/1.1
	fields [][]hpack.HeaderField
	events []string // over HTTP/2: DATA lengths and stream ends
	// records are the events by the TLS record they came in.
	records [][]string
	conns   int
}

func (s *wsServer) note(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// start returns the server's base URL, with a ws scheme, and the option that trusts it.
func (s *wsServer) start(t *testing.T) (string, Option) {
	t.Helper()
	cert, trust := selfSigned(t)
	ln := listen(t)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			s.note(func() { s.hellos = append(s.hellos, slices.Clone(hi.SupportedProtos)) })
			return nil, nil
		},
	}
	if s.h2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	serveConns(t, ln, func(_ int, raw net.Conn) {
		s.note(func() { s.conns++ })
		if s.noTLS {
			s.serveH1(raw)
			return
		}
		conn := tls.Server(raw, cfg)
		defer conn.Close()
		if conn.Handshake() != nil {
			return
		}
		if conn.ConnectionState().NegotiatedProtocol == "h2" {
			s.serveH2(conn)
			return
		}
		s.serveH1(conn)
	})
	if s.noTLS {
		return "ws://" + ln.Addr().String(), trust
	}
	return "wss://" + ln.Addr().String(), trust
}

func (s *wsServer) serveH1(conn net.Conn) {
	br := bufio.NewReader(conn)
	for {
		var head strings.Builder
		for !strings.HasSuffix(head.String(), "\r\n\r\n") {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head.String())))
		if err != nil {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		if key == "" {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
			continue
		}
		s.note(func() { s.heads = append(s.heads, head.String()) })
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: upgrade\r\n" +
			"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"
		if s.answer != nil {
			resp = s.answer(resp)
		}
		if _, err := io.WriteString(conn, resp); err != nil {
			return
		}
		for {
			first, p, err := readClientFrame(br)
			if err != nil {
				return
			}
			if _, err := conn.Write(serverFrame(first, p)); err != nil || first&15 == 8 {
				return
			}
		}
	}
}

func (s *wsServer) serveH2(conn net.Conn) {
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(conn, bufio.NewReaderSize(readFunc(func(p []byte) (int, error) {
		s.note(func() { s.records = append(s.records, nil) })
		return conn.Read(p) // at most a record
	}), 1<<15))
	event := func(ev string) {
		s.note(func() {
			s.events = append(s.events, ev)
			last := &s.records[len(s.records)-1]
			*last = append(*last, ev)
		})
	}
	dec := hpack.NewDecoder(65536, nil)
	if fr.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1}) != nil {
		return
	}
	streams := make(map[uint32]*bytes.Buffer)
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
		case *http2.HeadersFrame:
			fields, err := dec.DecodeFull(f.HeaderBlockFragment())
			if err != nil {
				return
			}
			if !slices.ContainsFunc(fields, func(h hpack.HeaderField) bool {
				return h.Name == ":protocol"
			}) {
				h2Stream{id: f.StreamID, fr: fr}.respond("h2")
				continue
			}
			s.note(func() { s.fields = append(s.fields, fields) })
			var block []byte
			_ = hpack.NewEncoder(sliceWriter{&block}).
				WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID: f.StreamID, BlockFragment: block, EndHeaders: true,
			})
			streams[f.StreamID] = new(bytes.Buffer)
		case *http2.RSTStreamFrame:
			event("reset " + f.ErrCode.String())
		case *http2.DataFrame:
			n := uint32(len(f.Data()))
			ev := fmt.Sprint(n)
			if f.StreamEnded() {
				ev += " end"
			}
			event(ev)
			if n > 0 {
				_ = fr.WriteWindowUpdate(0, n)
				if !f.StreamEnded() {
					_ = fr.WriteWindowUpdate(f.StreamID, n)
				}
			}
			buf := streams[f.StreamID]
			buf.Write(f.Data())
			for {
				rest := bytes.NewReader(buf.Bytes())
				first, p, err := readClientFrame(bufio.NewReader(rest))
				if err != nil {
					break
				}
				buf.Next(clientFrameLen(len(p)))
				out := serverFrame(first, p)
				if string(p) == "close" {
					out = serverFrame(0x88, []byte("\x03\xe8bye"))
				}
				for len(out) > 16384 {
					_ = fr.WriteData(f.StreamID, false, out[:16384])
					out = out[16384:]
				}
				_ = fr.WriteData(f.StreamID, first&15 == 8, out)
			}
		}
	}
}

type readFunc func(p []byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

func readClientFrame(br *bufio.Reader) (byte, []byte, error) {
	var h [8]byte
	if _, err := io.ReadFull(br, h[:2]); err != nil {
		return 0, nil, err
	}
	first, n := h[0], int(h[1]&0x7f)
	switch n {
	case 126:
		if _, err := io.ReadFull(br, h[:2]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(h[:]))
	case 127:
		if _, err := io.ReadFull(br, h[:8]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(h[:]))
	}
	p := make([]byte, 4+n)
	if _, err := io.ReadFull(br, p); err != nil {
		return 0, nil, err
	}
	key, p := p[:4], p[4:]
	for i := range p {
		p[i] ^= key[i%4]
	}
	return first, p, nil
}

func clientFrameLen(n int) int { return len(serverFrame(0, make([]byte, n))) + 4 }

func serverFrame(first byte, p []byte) []byte {
	if string(p) == "fault" {
		first |= 0x30 // reserved bits
	}
	switch n := len(p); {
	case n < 126:
		return append([]byte{first, byte(n)}, p...)
	case n < 1<<16:
		return append(binary.BigEndian.AppendUint16([]byte{first, 126}, uint16(n)), p...)
	default:
		return append(binary.BigEndian.AppendUint64([]byte{first, 127}, uint64(n)), p...)
	}
}

func dialWS(t *testing.T, c *Client, url string, header ...Field) *WebSocket {
	t.Helper()
	req := get(t, "http://x/")
	req.URL, req.Header = mustURL(t, url), header
	ws, err := c.DialWebSocket(timeoutCtx(t), req)
	if err != nil {
		t.Fatalf("DialWebSocket: %v", err)
	}
	t.Cleanup(ws.CloseNow)
	return ws
}

func echoes(t *testing.T, ws *WebSocket, p string) {
	t.Helper()
	if err := ws.Write(timeoutCtx(t), MessageText, []byte(p)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	typ, got, err := ws.Read(timeoutCtx(t))
	if err != nil || typ != MessageText || string(got) != p {
		t.Fatalf("Read = type %d, %d octets, %v; want the %d sent", typ, len(got), err, len(p))
	}
}

// TestWebSocketH1 checks the hello and head each preset opens a WebSocket with on a connection
// of its own. The wants are the lab's captures.
func TestWebSocketH1(t *testing.T) {
	tests := []struct {
		preset    string
		wantALPN  []string
		wantNames string
		origin    bool
	}{
		{
			preset: "chrome-158", wantALPN: []string{"http/1.1"}, origin: true,
			wantNames: "Host Connection Pragma Cache-Control User-Agent Upgrade Origin " +
				"Sec-WebSocket-Version Accept-Encoding Accept-Language Cookie X-App Sec-WebSocket-Key " +
				"Sec-WebSocket-Extensions Sec-WebSocket-Protocol",
		},
		{
			preset: "firefox-161", wantALPN: []string{"http/1.1"}, origin: true,
			wantNames: "Host User-Agent Accept Accept-Language Accept-Encoding X-App " +
				"Sec-WebSocket-Version Origin Sec-WebSocket-Protocol Sec-WebSocket-Extensions " +
				"Sec-WebSocket-Key Connection Cookie Sec-Fetch-Dest Sec-Fetch-Mode Sec-Fetch-Site " +
				"Pragma Cache-Control Upgrade",
		},
		{
			// The lab's page sent no X-App; the rest are in the order it did.
			preset: "safari-27", wantALPN: []string{"http/1.1"}, origin: true,
			wantNames: "Host Origin Pragma Sec-Fetch-Site Sec-WebSocket-Protocol " +
				"Sec-WebSocket-Version X-App Sec-Fetch-Mode User-Agent Sec-WebSocket-Extensions " +
				"Cache-Control Sec-Fetch-Dest Accept Accept-Language Priority Accept-Encoding Cookie " +
				"Sec-WebSocket-Key Connection Upgrade",
		},
		{
			preset: "okhttp-jvm-25", wantALPN: []string{"http/1.1"},
			wantNames: "Cookie Sec-WebSocket-Protocol X-App Upgrade Connection Sec-WebSocket-Key " +
				"Sec-WebSocket-Version Sec-WebSocket-Extensions Host Accept-Encoding User-Agent",
		},
		{
			preset: "dotnet-10",
			wantNames: "Host Cookie X-App Connection Upgrade Sec-WebSocket-Key " +
				"Sec-WebSocket-Version Sec-WebSocket-Protocol",
		},
		{
			preset: "curl-8.23",
			wantNames: "Host User-Agent Accept Cookie Upgrade Sec-WebSocket-Version " +
				"Sec-WebSocket-Key Sec-WebSocket-Protocol X-App Connection",
		},
	}
	for _, tt := range tests {
		for _, plain := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/plain=%v", tt.preset, plain), func(t *testing.T) {
				leakCheck(t)
				s := &wsServer{noTLS: plain, answer: func(head string) string {
					return strings.TrimSuffix(head, "\r\n") + "Sec-WebSocket-Protocol: b\r\n\r\n"
				}}
				u, trust := s.start(t)
				c := newClient(t, preset(t, tt.preset, nil), trust)
				ws := dialWS(t, c, u+"/chat?room=1", Field{Name: "Cookie", Value: "a=1"},
					Field{Name: "Sec-WebSocket-Protocol", Value: "a, b"},
					Field{Name: "X-App", Value: "1"})
				if ws.Subprotocol() != "b" || ws.Response().StatusCode != 101 ||
					ws.Response().Proto != ProtoHTTP11 {
					t.Errorf("opened with subprotocol %q, status %d over %v", ws.Subprotocol(),
						ws.Response().StatusCode, ws.Response().Proto)
				}
				echoes(t, ws, "hello")
				echoes(t, ws, strings.Repeat("long ", 50000))
				if err := ws.Close(timeoutCtx(t), CloseNormal, "bye"); err != nil {
					t.Errorf("Close: %v", err)
				}

				lines := strings.Split(strings.TrimSuffix(s.heads[0], "\r\n\r\n"), "\r\n")
				if lines[0] != "GET /chat?room=1 HTTP/1.1" {
					t.Errorf("request line = %q", lines[0])
				}
				var names []string
				for _, l := range lines[1:] {
					name, value, _ := strings.Cut(l, ": ")
					names = append(names, name)
					scheme := "https://"
					if plain {
						scheme = "http://"
					}
					if want := scheme + strings.SplitN(u, "//", 2)[1]; name == "Origin" && value != want {
						t.Errorf("Origin = %q, want %q", value, want)
					}
				}
				want := tt.wantNames
				if plain {
					want = regexp.MustCompile(`Sec-Fetch-\S+ `).ReplaceAllString(want, "")
				}
				if got := strings.Join(names, " "); got != want {
					t.Errorf("headers = %s\nwant      %s", got, want)
				}
				if !plain && !slices.Equal(s.hellos[0], tt.wantALPN) {
					t.Errorf("hello offers %q, want %q", s.hellos[0], tt.wantALPN)
				}
			})
		}
	}
}

// TestWebSocketH2 checks which connection Chrome and Firefox open a WebSocket on when the server
// takes them over HTTP/2, and what they send there.
func TestWebSocketH2(t *testing.T) {
	type step string
	const (
		request   step = "request"
		websocket step = "websocket"
		idle      step = "close idle"
	)
	tests := []struct {
		name, preset string
		steps        []step
		wantProtos   []Proto // of each WebSocket
		wantConns    int
	}{
		{
			name: "chrome takes the open connection", preset: "chrome-158",
			steps: []step{request, websocket, websocket}, wantProtos: []Proto{ProtoH2, ProtoH2},
			wantConns: 1,
		},
		{
			name: "chrome opens none", preset: "chrome-158",
			steps: []step{websocket, request, idle, websocket}, wantProtos: []Proto{ProtoHTTP11, ProtoHTTP11},
			wantConns: 3,
		},
		{
			name: "firefox opens one once it knows", preset: "firefox-161",
			steps:      []step{websocket, request, idle, websocket, websocket},
			wantProtos: []Proto{ProtoHTTP11, ProtoH2, ProtoH2}, wantConns: 3,
		},
		{
			name: "safari takes the open connection", preset: "safari-27",
			steps: []step{request, websocket, websocket}, wantProtos: []Proto{ProtoH2, ProtoH2},
			wantConns: 1,
		},
		{
			name: "okhttp never", preset: "okhttp-jvm-25", steps: []step{request, websocket},
			wantProtos: []Proto{ProtoHTTP11}, wantConns: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := &wsServer{h2: true}
			u, trust := s.start(t)
			c := newClient(t, preset(t, tt.preset, nil), trust)
			var protos []Proto
			for _, st := range tt.steps {
				switch st {
				case request:
					do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))
				case idle:
					c.CloseIdle()
				case websocket:
					ws := dialWS(t, c, u+"/chat")
					protos = append(protos, ws.Response().Proto)
					echoes(t, ws, "hello")
					// Above every window there is, so it needs the server's updates.
					echoes(t, ws, strings.Repeat("0123456789abcdef", 20000))
					if err := ws.Close(timeoutCtx(t), CloseNormal, ""); err != nil {
						t.Errorf("Close: %v", err)
					}
				}
			}
			if !slices.Equal(protos, tt.wantProtos) {
				t.Errorf("WebSockets went over %v, want %v", protos, tt.wantProtos)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.conns != tt.wantConns {
				t.Errorf("server saw %d connections, want %d", s.conns, tt.wantConns)
			}
		})
	}
}

// TestWebSocketH2Wire checks the request and the DATA frames of a WebSocket over HTTP/2.
func TestWebSocketH2Wire(t *testing.T) {
	const deflate = "permessage-deflate"
	tests := []struct {
		preset     string
		wantFields string
		wantEvents []string
	}{
		{
			preset: "chrome-158",
			wantFields: ":method=CONNECT :authority :scheme=https :path=/chat :protocol=websocket pragma " +
				"cache-control user-agent origin sec-websocket-version=13 accept-encoding accept-language " +
				"x-app sec-websocket-extensions",
			// 40000 octets and a header of 8, then the Close.
			wantEvents: []string{"16375", "16375", "7258", "8 end"},
		},
		{
			preset: "firefox-161",
			wantFields: ":method=CONNECT :path=/chat :authority :scheme=https :protocol=websocket " +
				"user-agent accept accept-language accept-encoding x-app sec-websocket-version=13 origin " +
				"sec-websocket-extensions sec-fetch-dest sec-fetch-mode sec-fetch-site pragma cache-control",
			wantEvents: []string{"8", "16000", "16000", "8000", "8"},
		},
		{
			preset: "safari-27",
			wantFields: ":method=CONNECT :scheme=https :authority :path=/chat :protocol=websocket origin " +
				"pragma sec-fetch-site sec-websocket-version=13 x-app sec-fetch-mode user-agent " +
				"sec-websocket-extensions cache-control sec-fetch-dest accept accept-language priority " +
				"accept-encoding",
			wantEvents: []string{"16374", "16374", "7260", "8", "reset NO_ERROR"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			s := &wsServer{h2: true}
			u, trust := s.start(t)
			c := newClient(t, preset(t, tt.preset, nil), trust)
			do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))
			ws := dialWS(t, c, u+"/chat", Field{Name: "X-App", Value: "1"})
			echoes(t, ws, strings.Repeat("x", 40000))
			if err := ws.Close(timeoutCtx(t), CloseNormal, ""); err != nil {
				t.Errorf("Close: %v", err)
			}
			// A request after it on the same connection shows the stream is all over.
			do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))

			s.mu.Lock()
			defer s.mu.Unlock()
			var fields []string
			for _, f := range s.fields[0] {
				switch f.Name {
				case ":method", ":scheme", ":path", ":protocol", "sec-websocket-version":
					fields = append(fields, f.Name+"="+f.Value)
				case "origin":
					if want := "https" + strings.TrimPrefix(u, "wss"); f.Value != want {
						t.Errorf("origin = %q, want %q", f.Value, want)
					}
					fallthrough
				default:
					fields = append(fields, f.Name)
				}
				if f.Name == "sec-websocket-extensions" && !strings.HasPrefix(f.Value, deflate) {
					t.Errorf("extensions = %q", f.Value)
				}
			}
			if got := strings.Join(fields, " "); got != tt.wantFields {
				t.Errorf("fields = %s\nwant     %s", got, tt.wantFields)
			}
			if !slices.Equal(s.events, tt.wantEvents) {
				t.Errorf("DATA = %q, want %q", s.events, tt.wantEvents)
			}
			if s.conns != 1 {
				t.Errorf("server saw %d connections, want 1", s.conns)
			}
		})
	}
}

// TestWebSocketH2Fault checks how a WebSocket over HTTP/2 ends when the server breaks the
// protocol: Chrome resets its stream, and Firefox drops the connection with all it carries.
func TestWebSocketH2Fault(t *testing.T) {
	tests := []struct {
		preset     string
		wantEvents []string
		wantOther  bool // the connection's other WebSocket lives on
	}{
		{preset: "chrome-158", wantEvents: []string{"11", "reset CANCEL"}, wantOther: true},
		{preset: "firefox-161", wantEvents: []string{"11"}},
		{preset: "safari-27", wantEvents: []string{"11", "reset NO_ERROR"}, wantOther: true},
	}
	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			s := &wsServer{h2: true}
			u, trust := s.start(t)
			c := newClient(t, preset(t, tt.preset, nil), trust)
			do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))
			other, ws := dialWS(t, c, u), dialWS(t, c, u)
			if err := ws.Write(timeoutCtx(t), MessageText, []byte("fault")); err != nil {
				t.Fatal(err)
			}
			_, _, err := ws.Read(timeoutCtx(t))
			if fe, ok := errors.AsType[*WebSocketFaultError](err); !ok || fe.Fault != wiredin.FaultReserved {
				t.Errorf("Read = %v, want the reserved bit", err)
			}
			ws.CloseNow()
			if tt.wantOther {
				eventually(t, "RST_STREAM", func() bool {
					s.mu.Lock()
					defer s.mu.Unlock()
					return len(s.events) == len(tt.wantEvents)
				})
				echoes(t, other, "alive")
			} else if _, _, err := other.Read(timeoutCtx(t)); err == nil {
				t.Error("the other WebSocket outlived the connection")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if got := s.events[:min(len(s.events), len(tt.wantEvents))]; !slices.Equal(got, tt.wantEvents) {
				t.Errorf("events = %q, want %q", got, tt.wantEvents)
			}
			if tt.wantOther && s.conns != 1 {
				t.Errorf("server saw %d connections, want 1", s.conns)
			}
		})
	}
}

// TestWebSocketH2Answer checks that Safari's answer to a Close is cut into DATA frames that leave
// in one TLS record with the end of the stream.
func TestWebSocketH2Answer(t *testing.T) {
	leakCheck(t)
	s := &wsServer{h2: true}
	u, trust := s.start(t)
	c := newClient(t, preset(t, "safari-27", nil), trust)
	do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))
	ws := dialWS(t, c, u)
	if err := ws.Write(timeoutCtx(t), MessageText, []byte("close")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ws.Read(timeoutCtx(t)); err == nil {
		t.Fatal("Read returned a message, want the Close")
	}
	want := []string{"2", "4", "5", "reset NO_ERROR"}
	eventually(t, "the answer", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.events) == 1+len(want)
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.ContainsFunc(s.records, func(r []string) bool { return slices.Equal(r, want) }) {
		t.Errorf("records = %q, want one of %q", s.records, want)
	}
}

// TestWebSocketGivesStreamBack checks that a WebSocket cut short frees its HTTP/2 stream.
func TestWebSocketGivesStreamBack(t *testing.T) {
	leakCheck(t)
	s := &wsServer{h2: true}
	u, trust := s.start(t)
	c := newClient(t, preset(t, "chrome-158", nil), trust)
	do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))
	ws := dialWS(t, c, u)
	c.CloseIdle() // the WebSocket's connection is not idle
	echoes(t, ws, "still open")
	ws.CloseNow()
	eventually(t, "RST_STREAM", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return slices.Contains(s.events, "reset CANCEL")
	})
	c.CloseIdle()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pools {
		if len(p.h2) != 0 {
			t.Errorf("the connection has %d streams after the WebSocket ended", p.h2[0].active)
		}
	}
}

// TestWebSocketRefused checks the answers that open no WebSocket.
func TestWebSocketRefused(t *testing.T) {
	replace := func(old, repl string) func(string) string {
		return func(head string) string { return strings.Replace(head, old, repl, 1) }
	}
	tests := []struct {
		name       string
		answer     func(string) string
		wantReason string
		wantStatus int
		wantBody   string
	}{
		{
			name: "status", wantReason: "status 403", wantStatus: 403, wantBody: "no entry",
			answer: func(string) string {
				return "HTTP/1.1 403 Forbidden\r\nContent-Length: 8\r\n\r\nno entry"
			},
		},
		{
			name: "no upgrade", answer: replace("Upgrade: WebSocket\r\n", ""),
			wantReason: "no Upgrade: websocket", wantStatus: 101,
		},
		{
			name: "two upgrades", answer: replace("WebSocket\r\n", "WebSocket, x\r\n"),
			wantReason: "no Upgrade: websocket", wantStatus: 101,
		},
		{
			name: "no connection", answer: replace("Connection: upgrade\r\n", ""),
			wantReason: "no Connection: Upgrade", wantStatus: 101,
		},
		{
			name: "wrong accept", answer: replace("Accept: ", "Accept: x"),
			wantReason: "wrong Sec-WebSocket-Accept", wantStatus: 101,
		},
		{
			name: "subprotocol", answer: replace("Upgrade:", "Sec-WebSocket-Protocol: c\r\nUpgrade:"),
			wantReason: `subprotocol "c" was not offered`, wantStatus: 101,
		},
		{
			name: "extension", answer: replace("Upgrade:", "Sec-WebSocket-Extensions: x\r\nUpgrade:"),
			wantReason: "the server accepted an extension the client did not offer", wantStatus: 101,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := &wsServer{answer: tt.answer}
			u, trust := s.start(t)
			c := newClient(t, preset(t, "chrome-158", nil), trust)
			req := &Request{URL: mustURL(t, u), Header: []Field{
				{Name: "Sec-WebSocket-Protocol", Value: "a, b"},
			}}
			_, err := c.DialWebSocket(timeoutCtx(t), req)
			if _, ok := errors.AsType[*RequestError](err); !ok {
				t.Errorf("error is a %T, want a *RequestError", err)
			}
			refused, ok := errors.AsType[*WebSocketRefusedError](err)
			if !ok || !strings.HasPrefix(refused.Reason, tt.wantReason) {
				t.Fatalf("DialWebSocket = %v, want %q", err, tt.wantReason)
			}
			body, err := io.ReadAll(refused.Response.Body)
			if err != nil || string(body) != tt.wantBody ||
				refused.Response.StatusCode != tt.wantStatus {
				t.Errorf("answer = %d %q, %v; want %d %q", refused.Response.StatusCode, body, err,
					tt.wantStatus, tt.wantBody)
			}
		})
	}
}

// TestWebSocketQueue checks how many WebSockets open at once, as Chrome 159 and Firefox 162 did.
func TestWebSocketQueue(t *testing.T) {
	tests := []struct {
		name, preset string
		ports        int // that the three WebSockets go to
		want         int // the most that open at once
	}{
		{name: "chrome", preset: "chrome-158", ports: 1, want: 1},
		{name: "chrome, a port each", preset: "chrome-158", ports: 3, want: 3},
		{name: "firefox, a port each", preset: "firefox-161", ports: 3, want: 1},
		{name: "okhttp", preset: "okhttp-jvm-25", ports: 1, want: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			var (
				mu        sync.Mutex
				now, most int
				full      = make(chan struct{})
			)
			answer := func(head string) string {
				mu.Lock()
				now++
				most = max(most, now)
				if now == tt.want {
					select {
					case <-full:
					default:
						close(full)
					}
				}
				mu.Unlock()
				select {
				case <-full:
				case <-time.After(5 * time.Second):
				}
				time.Sleep(50 * time.Millisecond) // for one too many to come
				mu.Lock()
				now--
				mu.Unlock()
				return head
			}
			var urls []string
			for range tt.ports {
				s := &wsServer{answer: answer, noTLS: true}
				u, _ := s.start(t)
				urls = append(urls, u)
			}
			c := newClient(t, preset(t, tt.preset, nil))
			var wg sync.WaitGroup
			for i := range 3 {
				wg.Go(func() {
					ws, err := c.DialWebSocket(timeoutCtx(t), &Request{URL: mustURL(t, urls[i%tt.ports])})
					if err != nil {
						t.Errorf("DialWebSocket: %v", err)
						return
					}
					ws.CloseNow()
				})
			}
			wg.Wait()
			if most != tt.want {
				t.Errorf("%d opened at once, want %d", most, tt.want)
			}
		})
	}
}

// TestWebSocketQueueContext checks that a WebSocket whose context ends leaves the queue.
func TestWebSocketQueueContext(t *testing.T) {
	leakCheck(t)
	arrived, answer := make(chan struct{}, 2), make(chan struct{})
	s := &wsServer{noTLS: true, answer: func(head string) string {
		arrived <- struct{}{}
		<-answer
		return head
	}}
	u, _ := s.start(t)
	c := newClient(t, preset(t, "chrome-158", nil))
	dial := func(ctx context.Context) error {
		ws, err := c.DialWebSocket(ctx, &Request{URL: mustURL(t, u)})
		if err == nil {
			ws.CloseNow()
		}
		return err
	}
	first := make(chan error, 1)
	go func() { first <- dial(timeoutCtx(t)) }()
	<-arrived
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := dial(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("DialWebSocket in the queue = %v, want the context's end", err)
	}
	close(answer)
	if err := <-first; err != nil {
		t.Errorf("the first DialWebSocket: %v", err)
	}
	if err := dial(timeoutCtx(t)); err != nil {
		t.Errorf("DialWebSocket after it: %v", err)
	}
}

func TestWebSocketRejects(t *testing.T) {
	header := func(name string) func(*Request) {
		return func(r *Request) { r.Header = []Field{{Name: name, Value: "x"}} }
	}
	tests := []struct {
		name   string
		preset string
		give   func(*Request)
	}{
		{name: "no websocket client", preset: "python-urllib-3.14", give: func(*Request) {}},
		{name: "scheme", give: func(r *Request) { r.URL.Scheme = "https" }},
		{name: "no url", give: func(r *Request) { r.URL = nil }},
		{name: "method", give: func(r *Request) { r.Method = "POST" }},
		{name: "body", give: func(r *Request) { r.Body = BytesBody([]byte("x")) }},
		{name: "key", give: header("sec-websocket-key")},
		{name: "upgrade", give: header("Upgrade")},
		{name: "bad header", give: header("a b")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.preset == "" {
				tt.preset = "chrome-158"
			}
			c := newClient(t, preset(t, tt.preset, nil))
			req := &Request{URL: mustURL(t, "wss://127.0.0.1:1/")}
			tt.give(req)
			_, err := c.DialWebSocket(timeoutCtx(t), req)
			re, ok := errors.AsType[*RequestError](err)
			if !ok || re.Phase != 0 {
				t.Errorf("DialWebSocket = %v, want a *RequestError before any dial", err)
			}
		})
	}
	c := newClient(t, preset(t, "chrome-158", nil))
	c.Close()
	_, err := c.DialWebSocket(timeoutCtx(t), &Request{URL: mustURL(t, "wss://127.0.0.1:1/")})
	if !errors.Is(err, ErrClosed) {
		t.Errorf("DialWebSocket on a closed client = %v, want %v", err, ErrClosed)
	}
}

// TestWebSocketOutlivesContext checks that the context bounds the opening alone.
func TestWebSocketOutlivesContext(t *testing.T) {
	leakCheck(t)
	for _, h2 := range []bool{false, true} {
		s := &wsServer{h2: h2}
		u, trust := s.start(t)
		c := newClient(t, preset(t, "chrome-158", nil), trust)
		if h2 {
			do(t, c, get(t, "https"+strings.TrimPrefix(u, "wss")))
		}
		ctx, cancel := context.WithCancel(context.Background())
		ws, err := c.DialWebSocket(ctx, &Request{URL: mustURL(t, u)})
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		time.Sleep(20 * time.Millisecond)
		echoes(t, ws, "still here")
		ws.CloseNow()
	}

	// A server that never answers.
	ln := listen(t)
	serveConns(t, ln, func(_ int, conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })
	c := newClient(t, preset(t, "chrome-158", nil))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := c.DialWebSocket(ctx, &Request{URL: mustURL(t, "ws://"+ln.Addr().String())})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("DialWebSocket = %v, want %v", err, context.DeadlineExceeded)
	}
}

// TestUpgrade checks that a request with an Upgrade gets HTTP/1.1, and with a 101 the
// connection, which outlives the context.
func TestUpgrade(t *testing.T) {
	const head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: lab\r\n\r\n"
	leakCheck(t)
	cert, trust := selfSigned(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	ln := listen(t)
	serveConns(t, ln, func(_ int, raw net.Conn) {
		conn := tls.Server(raw, cfg)
		defer conn.Close()
		if conn.Handshake() != nil || conn.ConnectionState().NegotiatedProtocol == "h2" {
			return
		}
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.URL.Path == "/no" {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno")
			return
		}
		// The first octets of the new protocol share a write with the head.
		_, _ = io.WriteString(conn, head+"hi ")
		_, _ = io.Copy(conn, br)
	})
	base := "https://" + ln.Addr().String()
	c := newClient(t, preset(t, "chrome-158", nil), trust, WithDecompression())
	fields := []Field{{Name: "Connection", Value: "Upgrade"}, {Name: "Upgrade", Value: "lab"}}

	exchange := func(t *testing.T, rc io.ReadCloser) {
		t.Helper()
		rw, ok := rc.(io.ReadWriteCloser)
		if !ok {
			t.Fatalf("the body of a 101 is a %T, want an io.ReadWriteCloser", rc)
		}
		if _, err := io.WriteString(rw, "there"); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len("hi there"))
		if _, err := io.ReadFull(rw, got); err != nil || string(got) != "hi there" {
			t.Errorf("read %q, %v", got, err)
		}
		if err := rw.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := rw.Write([]byte("x")); err == nil {
			t.Error("Write after Close = nil")
		}
	}
	t.Run("do", func(t *testing.T) {
		req := get(t, base)
		req.Header = fields
		ctx, cancel := context.WithCancel(context.Background())
		resp, err := c.Do(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		time.Sleep(20 * time.Millisecond)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Errorf("status = %d", resp.StatusCode)
		}
		exchange(t, resp.Body)
	})
	t.Run("round tripper", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, base, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "lab")
		resp, err := c.RoundTripper().RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, resp.Body)
	})
	t.Run("declined", func(t *testing.T) {
		req := get(t, base+"/no")
		req.Header = fields
		resp, body := do(t, c, req)
		if resp.StatusCode != 200 || body != "no" {
			t.Errorf("got %d %q, want 200 no", resp.StatusCode, body)
		}
	})
}

// TestPlainHeaders checks what the browsers leave out over http and ws. The wants are the lab's
// captures of their fetch() and WebSocket at another host.
func TestPlainHeaders(t *testing.T) {
	tests := []struct {
		preset  string
		wantGet string
		wantWS  string
	}{
		{
			preset: "chrome-158",
			wantGet: "Host Connection User-Agent Accept Referer Accept-Encoding Accept-Language " +
				"Cookie",
			wantWS: "Host Connection Pragma Cache-Control User-Agent Upgrade Origin " +
				"Sec-WebSocket-Version Accept-Encoding Accept-Language Cookie Sec-WebSocket-Key " +
				"Sec-WebSocket-Extensions",
		},
		{
			preset: "firefox-162",
			// The page's fetch() sent no Priority, over TLS neither.
			wantGet: "Host User-Agent Accept Accept-Language Accept-Encoding Referer Connection " +
				"Cookie Priority",
			wantWS: "Host User-Agent Accept Accept-Language Accept-Encoding Sec-WebSocket-Version " +
				"Origin Sec-WebSocket-Extensions Sec-WebSocket-Key Connection Cookie Pragma " +
				"Cache-Control Upgrade",
		},
		{
			preset: "safari-27",
			wantGet: "Host Referer User-Agent Accept Accept-Language Priority Accept-Encoding " +
				"Cookie Connection",
			wantWS: "Host User-Agent Cache-Control Sec-WebSocket-Version Sec-WebSocket-Extensions " +
				"Origin Pragma Accept Accept-Language Priority Accept-Encoding Cookie " +
				"Sec-WebSocket-Key Connection Upgrade",
		},
	}
	for _, tt := range tests {
		t.Run(tt.preset, func(t *testing.T) {
			leakCheck(t)
			heads := make(chan string, 1)
			ln := listen(t)
			serveConns(t, ln, func(_ int, conn net.Conn) {
				br := bufio.NewReader(conn)
				var head strings.Builder
				for !strings.HasSuffix(head.String(), "\r\n\r\n") {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					head.WriteString(line)
				}
				heads <- head.String()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			})
			c := newClient(t, preset(t, tt.preset, nil))
			check := func(what, want string) {
				t.Helper()
				head := <-heads
				var names []string
				for _, line := range strings.Split(strings.TrimSpace(head), "\r\n")[1:] {
					name, value, _ := strings.Cut(line, ": ")
					names = append(names, name)
					if name == "Accept-Encoding" && value != "gzip, deflate" {
						t.Errorf("%s: Accept-Encoding = %q, want gzip and deflate alone", what, value)
					}
				}
				if got := strings.Join(names, " "); got != want {
					t.Errorf("%s: headers\n%s\nwant\n%s", what, got, want)
				}
			}
			cookie := Field{Name: "Cookie", Value: "s=1"}

			req := get(t, "http://"+ln.Addr().String()+"/")
			req.Header = []Field{{Name: "Referer", Value: "http://x/"}, cookie}
			resp, err := c.Do(timeoutCtx(t), req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			resp.Body.Close()
			check("GET", tt.wantGet)

			ws := &Request{URL: mustURL(t, "ws://"+ln.Addr().String()+"/"), Header: []Field{cookie}}
			if _, err := c.DialWebSocket(timeoutCtx(t), ws); err == nil {
				t.Fatal("DialWebSocket took a 200")
			}
			check("WebSocket", tt.wantWS)
		})
	}
}

// forward listens on another port of 127.0.0.1 and joins its connections to addr.
func forward(t *testing.T, addr string) string {
	t.Helper()
	ln := listen(t)
	serveConns(t, ln, func(_ int, conn net.Conn) {
		to, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer to.Close()
		go func() {
			_, _ = io.Copy(to, conn)
			to.Close()
		}()
		_, _ = io.Copy(conn, to)
	})
	return ln.Addr().String()
}

func TestWebSocketRedirect(t *testing.T) {
	const opens = "" // the server's own answer
	redirect := func(status int, location string) string {
		return fmt.Sprintf("HTTP/1.1 %d No\r\nLocation: %s\r\nContent-Length: 2\r\n\r\nno", status, location)
	}
	tests := []struct {
		name         string
		preset       string
		answers      []string // the last one repeats; {other} is the server under another name
		wantPaths    []string
		wantStatus   int // of the refusal; 0: it opened
		wantCookie   bool
		wantNoOrigin bool // in the last request
	}{
		{
			name: "relative", preset: "safari-27", wantPaths: []string{"/a/start", "/a/b?c"},
			answers: []string{redirect(302, "b?c"), opens}, wantCookie: true,
		},
		{
			name: "every status", preset: "safari-27",
			answers: []string{
				redirect(301, "/1"), redirect(302, "/2"), redirect(303, "/3"), redirect(307, "/4"),
				redirect(308, "/5"), opens,
			},
			wantPaths: []string{"/a/start", "/1", "/2", "/3", "/4", "/5"}, wantCookie: true,
		},
		{
			name: "another host", preset: "safari-27",
			answers:   []string{redirect(302, "ws://{other}/x"), opens},
			wantPaths: []string{"/a/start", "/x"}, wantNoOrigin: true,
		},
		{
			name: "another port", preset: "safari-27",
			answers:   []string{redirect(302, "ws://{port}/x"), opens},
			wantPaths: []string{"/a/start", "/x"}, wantCookie: true, wantNoOrigin: true,
		},
		{
			name: "http URL", preset: "safari-27", answers: []string{redirect(302, "http://{other}/x")},
			wantPaths: []string{"/a/start"}, wantStatus: 302, wantCookie: true,
		},
		{
			name: "loop", preset: "safari-27", answers: []string{redirect(302, "/l")},
			wantPaths:  append([]string{"/a/start"}, slices.Repeat([]string{"/l"}, 20)...),
			wantStatus: 302, wantCookie: true,
		},
		{
			name: "no location", preset: "safari-27",
			answers:   []string{"HTTP/1.1 302 No\r\nContent-Length: 0\r\n\r\n"},
			wantPaths: []string{"/a/start"}, wantStatus: 302, wantCookie: true,
		},
		{
			name: "another scheme", preset: "safari-27", answers: []string{redirect(302, "ftp://x/")},
			wantPaths: []string{"/a/start"}, wantStatus: 302, wantCookie: true,
		},
		{
			name: "chrome follows none", preset: "chrome-158", answers: []string{redirect(302, "/b")},
			wantPaths: []string{"/a/start"}, wantStatus: 302, wantCookie: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			s := &wsServer{noTLS: true}
			var other, port string
			s.answer = func(head string) string {
				i := 0
				s.note(func() { i = min(len(s.heads), len(tt.answers)) - 1 })
				if tt.answers[i] == opens {
					return head
				}
				return strings.NewReplacer("{other}", other, "{port}", port).Replace(tt.answers[i])
			}
			u, _ := s.start(t)
			host := strings.TrimPrefix(u, "ws://")
			other = strings.Replace(host, "127.0.0.1", "localhost", 1)
			port = forward(t, host)
			c := newClient(t, preset(t, tt.preset, nil))
			ws, err := c.DialWebSocket(timeoutCtx(t), &Request{
				URL: mustURL(t, u+"/a/start"), Header: []Field{{Name: "Cookie", Value: "s=1"}},
			})
			status := 0
			if refused, ok := errors.AsType[*WebSocketRefusedError](err); ok {
				status = refused.Response.StatusCode
			} else if err != nil {
				t.Fatalf("DialWebSocket: %v", err)
			} else {
				echoes(t, ws, "hi")
				ws.CloseNow()
			}
			if status != tt.wantStatus {
				t.Errorf("refused with status %d, want %d", status, tt.wantStatus)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			var paths []string
			for i, h := range s.heads {
				paths = append(paths, strings.Fields(h)[1])
				want := !tt.wantNoOrigin || i < len(s.heads)-1
				if got := strings.Contains(h, "\r\nOrigin: http://"+host+"\r\n"); got != want {
					t.Errorf("a request has the first one's origin: %v, want %v:\n%s", got, want, h)
				}
			}
			if !slices.Equal(paths, tt.wantPaths) {
				t.Errorf("paths = %q, want %q", paths, tt.wantPaths)
			}
			if got := strings.Contains(s.heads[len(s.heads)-1], "\r\nCookie: "); got != tt.wantCookie {
				t.Errorf("the last request has a cookie: %v, want %v", got, tt.wantCookie)
			}
		})
	}
}
