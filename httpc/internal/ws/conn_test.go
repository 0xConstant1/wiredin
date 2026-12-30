package ws

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/0xConstant1/wiredin"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func stack(t *testing.T, name string) wiredin.WebSocketStack {
	t.Helper()
	s, ok := wiredin.HTTPStackByName(name)
	if !ok || s.WebSocket == nil {
		t.Fatalf("no built-in stack %q with a WebSocket", name)
	}
	return *s.WebSocket
}

// tcp is the client's end of a connection, which records the length of each write.
type tcp struct {
	net.Conn
	mu     sync.Mutex
	writes []int
	last   bool // WriteLast was the last write
}

func (c *tcp) Write(p []byte) (int, error) { return c.write(p, false) }

func (c *tcp) WriteLast(p []byte) (int, error) { return c.write(p, true) }

func (c *tcp) WritePieces(p []byte, cuts []int, last bool) error {
	for _, n := range append(cuts, len(p)) {
		n = min(n, len(p))
		if n == 0 {
			break
		}
		if _, err := c.write(p[:n], last); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func (c *tcp) write(p []byte, last bool) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, len(p))
	c.last = last
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *tcp) take() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.writes
	c.writes = nil
	return w
}

// got is a frame the server received, unmasked.
type got struct {
	op       int
	fin, z   bool
	payload  []byte
	unmasked bool
}

func (g got) String() string {
	s := fmt.Sprintf("%x:%d", g.op, len(g.payload))
	if g.z {
		s += "z"
	}
	if !g.fin {
		s += "-"
	}
	return s
}

// server is the other end: it reads frames into frames, which closes at the connection's end.
type server struct {
	t      *testing.T
	nc     net.Conn
	frames chan got
}

func (s *server) read() {
	defer close(s.frames)
	br := bufio.NewReader(s.nc)
	for {
		var b [2]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		n := uint64(b[1] & 0x7f)
		switch n {
		case 126:
			var l [2]byte
			_, _ = io.ReadFull(br, l[:])
			n = uint64(binary.BigEndian.Uint16(l[:]))
		case 127:
			var l [8]byte
			_, _ = io.ReadFull(br, l[:])
			n = binary.BigEndian.Uint64(l[:])
		}
		var key [4]byte
		if b[1]&0x80 != 0 {
			_, _ = io.ReadFull(br, key[:])
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(br, p); err != nil {
			return
		}
		for i := range p {
			p[i] ^= key[i%4]
		}
		s.frames <- got{
			op: int(b[0] & 15), fin: b[0]&0x80 != 0, z: b[0]&0x40 != 0, payload: p,
			unmasked: b[1]&0x80 == 0,
		}
	}
}

// next returns the next frame, or fails after a while.
func (s *server) next() got {
	s.t.Helper()
	select {
	case g, ok := <-s.frames:
		if !ok {
			s.t.Fatal("the client hung up")
		}
		if g.unmasked {
			s.t.Errorf("frame %v is not masked", g)
		}
		return g
	case <-time.After(5 * time.Second):
		s.t.Fatal("no frame came")
	}
	return got{}
}

func (s *server) send(p string) {
	s.t.Helper()
	if _, err := io.WriteString(s.nc, p); err != nil {
		s.t.Fatalf("server write: %v", err)
	}
}

// hungUp waits for the client to end the connection.
func (s *server) hungUp() {
	s.t.Helper()
	select {
	case g, ok := <-s.frames:
		if ok {
			s.t.Fatalf("got frame %v %q, want the end of the connection", g, g.payload)
		}
	case <-time.After(5 * time.Second):
		s.t.Fatal("the client did not hang up")
	}
}

func open(t *testing.T, s wiredin.WebSocketStack, d *Deflate) (*Conn, *tcp, *server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client := &tcp{Conn: nc}
	c, err := New(client, s, d)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{t: t, nc: peer, frames: make(chan got, 100)}
	go srv.read()
	t.Cleanup(func() {
		c.CloseNow()
		peer.Close()
		for range srv.frames {
		}
	})
	return c, client, srv
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

// frame is a server's frame.
func frame(first byte, payload string) string {
	switch n := len(payload); {
	case n < 126:
		return string([]byte{first, byte(n)}) + payload
	case n < 1<<16:
		return string(binary.BigEndian.AppendUint16([]byte{first, 126}, uint16(n))) + payload
	default:
		return string(binary.BigEndian.AppendUint64([]byte{first, 127}, uint64(n))) + payload
	}
}

func closing(code uint16, reason string) string {
	return string(binary.BigEndian.AppendUint16(nil, code)) + reason
}

func noise(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(r.Uint32())
	}
	return p
}

// TestWrite checks the frames and writes a message leaves in. The wants are what the lab's
// clients sent.
func TestWrite(t *testing.T) {
	full := &Deflate{ClientWindow: _window}
	alone := &Deflate{ClientWindow: _window, ClientNoTakeover: true}
	tests := []struct {
		name       string
		stack      string
		deflate    *Deflate
		give       [][]byte
		wantFrames string
		wantWrites []int
	}{
		{
			name:  "chrome cuts where its ring wraps",
			stack: "chrome", give: [][]byte{noise(70510), noise(300000), nil},
			wantFrames: "2:70510 2:60490- 0:131000- 0:108510 2:0",
			wantWrites: []int{70524, 60498, 131014, 108524, 6},
		},
		{
			name:       "chrome never cuts 65536 octets",
			stack:      "chrome",
			give:       [][]byte{noise(101000), noise(65536), noise(100000), noise(101000), noise(65537)},
			wantFrames: "2:101000 2:65536 2:95464- 0:4536 2:101000 2:25464- 0:40073",
			wantWrites: []int{101014, 65550, 95478, 4544, 101014, 25472, 40081},
		},
		{
			name:  "chrome compresses everything",
			stack: "chrome", deflate: full, give: [][]byte{nil, []byte("x"), noise(300)},
			wantFrames: "2:1z 2:3z 2:306z", wantWrites: []int{7, 9, 314},
		},
		{
			name:  "firefox writes the header of 1001 octets apart",
			stack: "firefox", give: [][]byte{noise(1000), noise(1001), noise(70000)},
			wantFrames: "2:1000 2:1001 2:70000", wantWrites: []int{1008, 8, 1001, 14, 70000},
		},
		{
			name:  "firefox leaves an empty message alone",
			stack: "firefox", deflate: full, give: [][]byte{nil, noise(300)},
			wantFrames: "2:0 2:306z", wantWrites: []int{6, 314},
		},
		{
			name:  "firefox leaves what would not shrink alone when nothing carries over",
			stack: "firefox", deflate: alone, give: [][]byte{noise(300), bytes.Repeat([]byte("x"), 200)},
			wantFrames: "2:300 2:5z", wantWrites: []int{308, 11},
		},
		{
			name:  "safari compresses what shrinks, and the server can follow",
			stack: "safari", deflate: full,
			give: [][]byte{
				[]byte("hello"), nil, bytes.Repeat([]byte("x"), 200), noise(300),
				bytes.Repeat([]byte("x"), 200), bytes.Repeat([]byte("x"), 200),
			},
			wantFrames: "2:5 2:0 2:5z 2:300 2:5z 2:4z", wantWrites: []int{11, 6, 11, 308, 11, 10},
		},
		{
			name:  "okhttp writes segments of 8 KiB",
			stack: "okhttp4", give: [][]byte{noise(8184), noise(17000)},
			wantFrames: "2:8184 2:17000", wantWrites: []int{8192, 8, 8192, 8192, 616},
		},
		{
			name:  "okhttp compresses from 1024 octets",
			stack: "okhttp4", deflate: full,
			give:       [][]byte{bytes.Repeat([]byte("x"), 1023), noise(1100)},
			wantFrames: "2:1023 2:1106z", wantWrites: []int{1031, 1114},
		},
		{
			name:  "dotnet",
			stack: "dotnet", give: [][]byte{noise(70000)},
			wantFrames: "2:70000", wantWrites: []int{70014},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, client, srv := open(t, stack(t, tt.stack), tt.deflate)
			var frames []string
			var dec *decompressor
			if tt.deflate != nil {
				dec = &decompressor{d: &Deflate{ServerNoTakeover: tt.deflate.ClientNoTakeover}}
			}
			for i, p := range tt.give {
				if err := c.Write(ctx(t), Binary, p); err != nil {
					t.Fatalf("Write: %v", err)
				}
				var msg []byte
				deflated := false
				for g := srv.next(); ; g = srv.next() {
					frames = append(frames, g.String())
					msg = append(msg, g.payload...)
					deflated = deflated || g.z
					if g.fin {
						break
					}
				}
				if deflated {
					var err error
					if msg, err = dec.message(msg, 0); err != nil {
						t.Fatalf("message %d does not decompress: %v", i, err)
					}
				}
				if !bytes.Equal(msg, p) {
					t.Errorf("message %d arrived as %d other octets", i, len(msg))
				}
			}
			if got := strings.Join(frames, " "); got != tt.wantFrames {
				t.Errorf("frames = %s, want %s", got, tt.wantFrames)
			}
			if got := client.take(); !slices.Equal(got, tt.wantWrites) {
				t.Errorf("writes = %v, want %v", got, tt.wantWrites)
			}
		})
	}
}

// TestDeflateOctets checks what short messages compress to against the browsers' zlib.
func TestDeflateOctets(t *testing.T) {
	c, _, srv := open(t, stack(t, "chrome"), &Deflate{ClientWindow: _window})
	for _, tt := range []struct{ give, want string }{
		{give: "hello", want: "ca48cdc9c90700"},
		{give: "", want: "00"},
		{give: strings.Repeat("x", 200), want: "aa18260000"},
	} {
		if err := c.Write(ctx(t), Text, []byte(tt.give)); err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(srv.next().payload); got != tt.want {
			t.Errorf("%.10q compresses to %s, want %s", tt.give, got, tt.want)
		}
	}
}

// TestDeflateWindow checks that the client refers no further back than the server allowed.
func TestDeflateWindow(t *testing.T) {
	c, _, srv := open(t, stack(t, "firefox"), &Deflate{ClientWindow: 1 << 8})
	p := noise(600)
	for range 2 {
		if err := c.Write(ctx(t), Binary, p); err != nil {
			t.Fatal(err)
		}
		if g := srv.next(); len(g.payload) < 600 {
			t.Errorf("a message of 600 random octets took %d, so it refers 600 octets back",
				len(g.payload))
		}
	}
}

func TestRead(t *testing.T) {
	// The server's compressor, whose window carries over unless a test resets it.
	var z bytes.Buffer
	fw, err := flate.NewWriter(&z, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	squeeze := func(s string) string {
		z.Reset()
		_, _ = io.WriteString(fw, s)
		_ = fw.Flush()
		return strings.TrimSuffix(z.String(), _tail)
	}
	long := strings.Repeat("a long message ", 5000)
	first, second := squeeze(long), squeeze(long)
	if len(second) >= len(first) {
		t.Fatalf("the second message takes %d octets, not fewer than %d", len(second), len(first))
	}
	tests := []struct {
		name    string
		deflate *Deflate
		give    string
		want    []string
	}{
		{name: "text and empty binary", give: frame(0x81, "hé") + frame(0x82, ""), want: []string{"1hé", "2"}},
		{
			name: "fragments with a ping between",
			give: frame(0x01, "he") + frame(0x89, "p") + frame(0x00, "") + frame(0x80, "llo"),
			want: []string{"1hello"},
		},
		{
			name: "a character cut in two", give: frame(0x01, "\xc3") + frame(0x80, "\xa9"),
			want: []string{"1é"},
		},
		{name: "a long one", give: frame(0x82, long), want: []string{"2" + long}},
		{
			name: "compressed with a window that carries over", deflate: &Deflate{ClientWindow: _window},
			give: frame(0xc1, first) + frame(0x81, "plain") + frame(0x41, second[:9]) +
				frame(0x80, second[9:]),
			want: []string{"1" + long, "1plain", "1" + long},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, srv := open(t, stack(t, "chrome"), tt.deflate)
			go srv.send(tt.give)
			for _, want := range tt.want {
				typ, p, err := c.Read(ctx(t))
				if err != nil {
					t.Fatalf("Read: %v", err)
				}
				if got := fmt.Sprintf("%d%s", typ, p); got != want {
					t.Errorf("message = %.40q (%d octets), want %.40q (%d)", got, len(got), want, len(want))
				}
			}
		})
	}
}

func TestPingIsAnswered(t *testing.T) {
	_, _, srv := open(t, stack(t, "chrome"), nil)
	srv.send(frame(0x89, "lab") + frame(0x89, ""))
	for _, want := range []string{"lab", ""} {
		if g := srv.next(); g.op != 0xa || string(g.payload) != want {
			t.Errorf("got %v %q, want a Pong of %q", g, g.payload, want)
		}
	}
}

func TestPongEvery(t *testing.T) {
	c, _, srv := open(t, wiredin.WebSocketStack{PongEvery: 5 * time.Millisecond}, nil)
	for range 3 {
		if g := srv.next(); g.String() != "a:0" {
			t.Errorf("got %v, want an empty Pong", g)
		}
	}
	c.CloseNow()
}

// TestFaults checks what each client does when the server breaks a rule: the Close it sends, or
// none.
func TestFaults(t *testing.T) {
	const goesOn = "goes on"
	type wants map[string]string // by stack
	tests := []struct {
		name  string
		give  string
		fault wiredin.WebSocketFault
		want  wants
	}{
		{
			name: "masked", give: "\x81\x82\x01\x02\x03\x04" + "ij", fault: wiredin.FaultMasked,
			want: wants{
				"chrome": closing(1002, "Masked frame from server"), "firefox": goesOn, "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "reserved bit", give: frame(0xc1, "hi"), fault: wiredin.FaultReserved,
			want: wants{
				"chrome": closing(1002, "Invalid reserved bit"), "firefox": "", "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "opcode", give: frame(0x83, "hi"), fault: wiredin.FaultOpcode,
			want: wants{
				"chrome": closing(1002, "Unknown opcode"), "firefox": "", "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "text that is not UTF-8", give: frame(0x81, "\xff\xfe"), fault: wiredin.FaultUTF8,
			want: wants{
				"chrome": closing(1002, "Invalid UTF-8 in text frame"), "firefox": "", "okhttp4": goesOn,
				"dotnet": closing(1007, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "long ping", give: frame(0x89, strings.Repeat("p", 126)), fault: wiredin.FaultControl,
			want: wants{
				"chrome": closing(1002, "WebSocket Protocol Error"), "firefox": "", "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "fragmented ping", give: frame(0x09, "p"), fault: wiredin.FaultControl,
			want: wants{
				"chrome": closing(1002, "WebSocket Protocol Error"), "firefox": "", "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "continuation of nothing", give: frame(0x80, "p"), fault: wiredin.FaultContinuation,
			want: wants{
				"chrome": closing(1002, "Unexpected continuation"), "firefox": "", "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "message in a message", give: frame(0x01, "a") + frame(0x81, "b"),
			fault: wiredin.FaultUnfinished,
			want: wants{
				"chrome": closing(1002, "Previous data frame unfinished"), "firefox": "", "okhttp4": "",
				"dotnet": closing(1002, ""), "safari": closing(1002, ""),
			},
		},
		{
			name: "long length", give: "\x81\x7e\x00\x02hi", fault: wiredin.FaultLength,
			want: wants{
				"chrome": closing(1002, "WebSocket Protocol Error"), "firefox": "", "okhttp4": goesOn,
				"dotnet": goesOn, "safari": "",
			},
		},
		{
			name: "close code", give: frame(0x88, closing(1005, "")), fault: wiredin.FaultCloseCode,
			want: wants{"chrome": closing(1002, ""), "okhttp4": "", "dotnet": closing(1002, "")},
		},
		{
			name: "short close", give: frame(0x88, "\x03"), fault: wiredin.FaultCloseCode,
			want: wants{"chrome": closing(1002, ""), "okhttp4": "", "dotnet": closing(1002, ""), "safari": closing(1002, "")},
		},
	}
	for _, first := range []string{"\xff", "\xf4\x90", "\xc3a", "ok \xe2\x82\xac\xed\xa0"} {
		tests = append(tests, struct {
			name  string
			give  string
			fault wiredin.WebSocketFault
			want  wants
		}{
			// The frame says 100 octets, and the message is not over.
			name: fmt.Sprintf("text broken by %q", first), give: "\x01\x64" + first,
			fault: wiredin.FaultUTF8,
			want:  wants{"chrome": closing(1002, "Invalid UTF-8 in text frame"), "safari": closing(1002, "")},
		})
	}
	for _, tt := range tests {
		for name, want := range tt.want {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				c, _, srv := open(t, stack(t, name), nil)
				srv.send(tt.give)
				_, _, err := c.Read(ctx(t))
				if want == goesOn {
					if err != nil {
						t.Errorf("Read: %v, want the message", err)
					}
					return
				}
				fe, ok := errors.AsType[*FaultError](err)
				if !ok || fe.Fault != tt.fault {
					t.Errorf("Read = %v, want fault %d", err, tt.fault)
				}
				if want != "" {
					if g := srv.next(); g.op != 8 || string(g.payload) != want {
						t.Errorf("got %v %q, want a Close of %q", g, g.payload, want)
					}
				}
				srv.hungUp()
			})
		}
	}
}

// TestServerCloses checks the answer to the server's Close, and that Read reports it.
// TestServerCloseCodes checks what becomes of odd codes, as Chrome 159 and Firefox 162 did.
func TestServerCloseCodes(t *testing.T) {
	const fault = "fault"
	tests := []struct {
		code            uint16
		chrome, firefox string // the Close that answers it
	}{
		{0, closing(0, "why"), ""},
		{999, closing(999, "why"), closing(999, "why")},
		{1004, closing(1004, "why"), closing(1004, "why")},
		{1005, fault, ""},
		{1006, fault, ""},
		{1015, fault, ""},
		{2000, closing(2000, "why"), closing(2000, "why")},
		{65535, closing(65535, "why"), closing(65535, "why")},
	}
	for _, tt := range tests {
		for name, want := range map[string]string{"chrome": tt.chrome, "firefox": tt.firefox} {
			t.Run(fmt.Sprintf("%d/%s", tt.code, name), func(t *testing.T) {
				c, _, srv := open(t, stack(t, name), nil)
				srv.send(frame(0x88, closing(tt.code, "why")))
				_, _, err := c.Read(ctx(t))
				wantCode := CloseCode(tt.code)
				switch want {
				case fault:
					if _, ok := errors.AsType[*FaultError](err); !ok {
						t.Fatalf("Read = %v, want a fault", err)
					}
					want = closing(1002, "")
				case "":
					wantCode = CloseNoStatus
					fallthrough
				default:
					if ce, ok := errors.AsType[*CloseError](err); !ok || ce.Code != wantCode {
						t.Fatalf("Read = %v, want code %d", err, wantCode)
					}
				}
				if g := srv.next(); g.op != 8 || string(g.payload) != want {
					t.Errorf("got %v %q, want a Close of %q", g, g.payload, want)
				}
			})
		}
	}
}

// TestUTF8Checker checks it against the whole text, cut anywhere.
func TestUTF8Checker(t *testing.T) {
	for _, s := range []string{"", "plain", "κόσμε €𝄞", "\U0010ffff", "a\xf4\x90\x80\x80", "\xed\xa0\x80", "\xc0\xaf", "\x80", "€\xff"} {
		for i := range len(s) + 1 {
			for j := i; j <= len(s); j++ {
				var u utf8Checker
				var err error
				for _, p := range []string{s[:i], s[i:j], s[j:]} {
					if err == nil {
						_, err = u.Write([]byte(p))
					}
				}
				if (err == nil) != utf8.ValidString(s) {
					t.Errorf("%q cut at %d and %d: %v", s, i, j, err)
				}
			}
		}
	}
}

// TestSafariCloseCodes checks which codes Safari 27.2 answers, and that it hangs up on the rest.
func TestSafariCloseCodes(t *testing.T) {
	for code, answered := range map[uint16]bool{
		0: false, 999: false, 1000: true, 1001: true, 1002: true, 1003: true, 1004: false,
		1005: false, 1006: false, 1007: true, 1008: true, 1009: true, 1010: true, 1011: true,
		1012: false, 1013: false, 1014: false, 1015: true, 1016: false, 2999: false, 3000: true, 4999: true, 5000: false,
	} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			c, client, srv := open(t, stack(t, "safari"), nil)
			srv.send(frame(0x88, closing(code, "why")))
			_, _, err := c.Read(ctx(t))
			want, wantWrites := CloseNoStatus, []int(nil)
			if answered {
				want, wantWrites = CloseCode(code), []int{2, 4, 2, 3}
				if g := srv.next(); g.op != 8 || string(g.payload) != closing(code, "why") {
					t.Errorf("got %v %q, want the same Close", g, g.payload)
				}
			}
			if ce, ok := errors.AsType[*CloseError](err); !ok || ce.Code != want {
				t.Errorf("Read = %v, want code %d", err, want)
			}
			srv.hungUp()
			if got := client.take(); !slices.Equal(got, wantWrites) {
				t.Errorf("writes = %v, want %v", got, wantWrites)
			}
			if err := c.Close(ctx(t), CloseNormal, ""); err != nil {
				t.Errorf("Close after the server's = %v, want nil", err)
			}
		})
	}
}

// TestAnswerInPieces checks that Safari's answers are cut and what its app sends is not.
func TestAnswerInPieces(t *testing.T) {
	c, client, srv := open(t, stack(t, "safari"), nil)
	srv.send(frame(0x89, "lab"))
	if g := srv.next(); g.op != 10 || string(g.payload) != "lab" {
		t.Fatalf("got %v %q, want a Pong", g, g.payload)
	}
	if err := c.Write(ctx(t), Text, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	srv.next()
	go func() { _ = c.Close(ctx(t), CloseNormal, "bye") }()
	srv.next()
	if got, want := client.take(), []int{2, 4, 3, 11, 11}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
}

func TestServerCloses(t *testing.T) {
	tests := []struct {
		name, stack string
		give        string
		want        CloseError
		wantAnswer  string
	}{
		{
			name: "code and reason", stack: "chrome", give: closing(1001, "bye"),
			want: CloseError{Code: CloseGoingAway, Reason: "bye"}, wantAnswer: closing(1001, "bye"),
		},
		{name: "empty", stack: "firefox", want: CloseError{Code: CloseNoStatus}},
		{
			name: "code firefox takes for none", stack: "firefox", give: closing(1005, ""),
			want: CloseError{Code: CloseNoStatus},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := stack(t, tt.stack)
			s.HangupTimeout = time.Minute
			c, client, srv := open(t, s, nil)
			srv.send(frame(0x88, tt.give))
			if g := srv.next(); g.op != 8 || string(g.payload) != tt.wantAnswer {
				t.Errorf("answer = %v %q, want a Close of %q", g, g.payload, tt.wantAnswer)
			}
			_, _, err := c.Read(ctx(t))
			ce, ok := errors.AsType[*CloseError](err)
			if !ok || *ce != tt.want {
				t.Errorf("Read = %v, want %v", err, &tt.want)
			}
			if err := c.Write(ctx(t), Text, nil); !errors.Is(err, ce) {
				t.Errorf("Write = %v, want %v", err, ce)
			}
			client.mu.Lock()
			if !client.last {
				t.Error("the Close was not said to be the last write")
			}
			client.mu.Unlock()
			srv.nc.Close()
			if err := c.Close(ctx(t), CloseNormal, ""); err != nil {
				t.Errorf("Close after the server's = %v, want nil", err)
			}
		})
	}
}

// TestAppCloses checks that a library leaves the server's Close to its app.
func TestAppCloses(t *testing.T) {
	c, _, srv := open(t, stack(t, "dotnet"), nil)
	srv.send(frame(0x88, closing(1000, "bye")))
	if _, _, err := c.Read(ctx(t)); err == nil {
		t.Fatal("Read returned a message, want the Close")
	}
	select {
	case g := <-srv.frames:
		t.Fatalf("got %v before the app closed", g)
	case <-time.After(20 * time.Millisecond):
	}
	done := make(chan error)
	go func() { done <- c.Close(ctx(t), CloseNormal, "app") }()
	if g := srv.next(); g.op != 8 || string(g.payload) != closing(1000, "app") {
		t.Errorf("got %v %q, want the app's Close", g, g.payload)
	}
	srv.nc.Close()
	if err := <-done; err != nil {
		t.Errorf("Close = %v", err)
	}
}

// TestClose checks how long a client that closes first waits for the server.
func TestClose(t *testing.T) {
	const short = 50 * time.Millisecond
	tests := []struct {
		name          string
		close, hangup time.Duration
		answer        bool
		server        bool // whether the server hangs up
		wantErr       bool
		wantWait      time.Duration // at least
	}{
		{name: "answered and hung up", close: time.Minute, hangup: time.Minute, answer: true, server: true},
		{name: "no wait for the hangup", close: time.Minute, answer: true},
		{name: "no hangup", close: time.Minute, hangup: short, answer: true, wantWait: short},
		{name: "no answer", close: short, hangup: time.Minute, wantErr: true, wantWait: short},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _, srv := open(t, wiredin.WebSocketStack{
				CloseTimeout: tt.close, HangupTimeout: tt.hangup,
			}, nil)
			// A message on its way when the client closes must not hold the Close up.
			srv.send(frame(0x81, "late"))
			start := time.Now()
			done := make(chan error)
			go func() { done <- c.Close(ctx(t), CloseNormal, "bye") }()
			if g := srv.next(); g.op != 8 || string(g.payload) != closing(1000, "bye") {
				t.Errorf("got %v %q, want a Close", g, g.payload)
			}
			if tt.answer {
				srv.send(frame(0x88, closing(1000, "bye")))
			}
			if tt.server {
				srv.nc.Close()
			}
			if err := <-done; (err != nil) != tt.wantErr {
				t.Errorf("Close = %v, want an error %v", err, tt.wantErr)
			}
			if took := time.Since(start); took < tt.wantWait || took > 5*time.Second {
				t.Errorf("Close took %v, want at least %v and no minute", took, tt.wantWait)
			}
			if _, _, err := c.Read(ctx(t)); err == nil {
				t.Error("Read after Close returned a message")
			}
		})
	}
}

func TestCloseRejects(t *testing.T) {
	tests := []struct {
		name   string
		code   CloseCode
		reason string
	}{
		{name: "code no one may send", code: 1006},
		{name: "code out of range", code: 5000},
		{name: "reason without a code", code: CloseNoStatus, reason: "x"},
		{name: "long reason", code: CloseNormal, reason: strings.Repeat("x", 124)},
		{name: "reason that is not UTF-8", code: CloseNormal, reason: "\xff"},
	}
	c, _, srv := open(t, wiredin.WebSocketStack{}, nil)
	for _, tt := range tests {
		if err := c.Close(ctx(t), tt.code, tt.reason); err == nil {
			t.Errorf("%s: Close = nil, want an error", tt.name)
		}
	}
	// A Close that was refused leaves the WebSocket open.
	if err := c.Write(ctx(t), Text, []byte("still here")); err != nil {
		t.Errorf("Write = %v", err)
	}
	srv.next()
}

func TestWriteRejects(t *testing.T) {
	c, client, _ := open(t, wiredin.WebSocketStack{}, nil)
	if err := c.Write(ctx(t), Text, []byte{0xff}); err == nil {
		t.Error("Write took text that is not UTF-8")
	}
	if err := c.Write(ctx(t), 9, nil); err == nil {
		t.Error("Write took a message type that is a Ping's opcode")
	}
	if err := c.Ping(ctx(t), make([]byte, 126)); err == nil {
		t.Error("Ping took 126 octets")
	}
	if w := client.take(); w != nil {
		t.Errorf("writes = %v, want none", w)
	}
}

func TestReadLimit(t *testing.T) {
	var z bytes.Buffer
	fw, _ := flate.NewWriter(&z, flate.BestCompression)
	_, _ = fw.Write(make([]byte, 1<<20))
	_ = fw.Flush()
	bomb := strings.TrimSuffix(z.String(), _tail)
	for name, give := range map[string]string{
		"frame":                frame(0x82, strings.Repeat("x", 5000)),
		"fragments":            frame(0x02, strings.Repeat("x", 3000)) + frame(0x80, strings.Repeat("x", 3000)),
		"length only, of 2^62": "\x82\x7f\x40\x00\x00\x00\x00\x00\x00\x00",
		"bomb":                 frame(0xc2, bomb),
	} {
		t.Run(name, func(t *testing.T) {
			c, _, srv := open(t, wiredin.WebSocketStack{}, &Deflate{ClientWindow: _window})
			c.SetReadLimit(4096)
			srv.send(frame(0x82, strings.Repeat("x", 4096)))
			if _, p, err := c.Read(ctx(t)); err != nil || len(p) != 4096 {
				t.Fatalf("Read at the limit = %d octets, %v", len(p), err)
			}
			srv.send(give)
			if _, _, err := c.Read(ctx(t)); !errors.Is(err, ErrTooBig) {
				t.Errorf("Read = %v, want %v", err, ErrTooBig)
			}
			if g := srv.next(); string(g.payload) != closing(1009, "") {
				t.Errorf("got %v %q, want a Close with 1009", g, g.payload)
			}
		})
	}
}

// TestContexts checks that a Read given up leaves the WebSocket open, and that a Write given up
// halfway ends it.
func TestContexts(t *testing.T) {
	c, _, srv := open(t, wiredin.WebSocketStack{}, nil)
	brief, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if _, _, err := c.Read(brief); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Read = %v, want %v", err, context.DeadlineExceeded)
	}
	srv.send(frame(0x81, "hi"))
	if _, p, err := c.Read(ctx(t)); err != nil || string(p) != "hi" {
		t.Fatalf("Read = %q, %v after one given up", p, err)
	}

	// Nobody takes the frames, so the socket fills.
	brief, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var err error
	for err == nil {
		err = c.Write(brief, Binary, make([]byte, 1<<20))
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Write = %v, want %v", err, context.DeadlineExceeded)
	}
	if _, _, err := c.Read(ctx(t)); err == nil {
		t.Error("Read returned a message after the connection ended")
	}
}

func TestServerVanishes(t *testing.T) {
	c, _, srv := open(t, stack(t, "chrome"), nil)
	srv.nc.Close()
	if _, _, err := c.Read(ctx(t)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Read = %v, want %v", err, io.ErrUnexpectedEOF)
	}
	if err := c.Close(ctx(t), CloseNormal, ""); err == nil {
		t.Error("Close = nil, want why there was no handshake")
	}
}

func TestCloseNowEndsRead(t *testing.T) {
	c, _, srv := open(t, stack(t, "chrome"), nil)
	done := make(chan error)
	go func() {
		_, _, err := c.Read(ctx(t))
		done <- err
	}()
	c.CloseNow()
	c.CloseNow()
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Errorf("Read = %v, want %v", err, ErrClosed)
	}
	srv.hungUp()
}

// TestManyWriters checks that messages and Pongs from several goroutines never mix.
func TestManyWriters(t *testing.T) {
	c, _, srv := open(t, stack(t, "chrome"), nil)
	const writers, each = 8, 20
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			for range each {
				if err := c.Write(ctx(t), Binary, bytes.Repeat([]byte{byte(i)}, 9000)); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		for range each {
			if _, err := io.WriteString(srv.nc, frame(0x89, "p")); err != nil {
				t.Errorf("server write: %v", err)
				return
			}
		}
	})
	msgs, pongs := 0, 0
	var msg []byte
	for msgs < writers*each || pongs < each {
		g := srv.next()
		if g.op == 0xa {
			pongs++
			continue
		}
		msg = append(msg, g.payload...)
		if !g.fin {
			continue
		}
		if len(msg) != 9000 || bytes.Count(msg, msg[:1]) != 9000 {
			t.Fatalf("message %d of %d octets mixes two", msgs, len(msg))
		}
		msg = msg[:0]
		msgs++
	}
	wg.Wait()
}

func TestParseDeflate(t *testing.T) {
	const offer = "permessage-deflate; client_max_window_bits"
	tests := []struct {
		name, offer, answer string
		want                *Deflate
		wantErr             bool
	}{
		{name: "none", offer: offer},
		{name: "plain", offer: offer, answer: "permessage-deflate", want: &Deflate{ClientWindow: _window}},
		{
			name: "all", offer: offer,
			answer: `Permessage-Deflate; server_no_context_takeover;client_no_context_takeover; ` +
				`server_max_window_bits=10; client_max_window_bits="9"`,
			want: &Deflate{ClientNoTakeover: true, ServerNoTakeover: true, ClientWindow: 512},
		},
		{name: "not offered", answer: "permessage-deflate", wantErr: true},
		{name: "another", offer: offer, answer: "x-webkit-deflate-frame", wantErr: true},
		{name: "two", offer: offer, answer: "permessage-deflate, permessage-deflate", wantErr: true},
		{name: "unknown parameter", offer: offer, answer: "permessage-deflate; x=1", wantErr: true},
		{name: "repeated", offer: offer, answer: "permessage-deflate; client_max_window_bits=9; client_max_window_bits=9", wantErr: true},
		{name: "bits out of range", offer: offer, answer: "permessage-deflate; server_max_window_bits=16", wantErr: true},
		{name: "bits with a leading zero", offer: offer, answer: "permessage-deflate; client_max_window_bits=010", wantErr: true},
		{name: "bits with a sign", offer: offer, answer: "permessage-deflate; client_max_window_bits=+9", wantErr: true},
		{name: "bits half quoted", offer: offer, answer: `permessage-deflate; client_max_window_bits="9`, wantErr: true},
		{name: "bits missing", offer: offer, answer: "permessage-deflate; client_max_window_bits", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseDeflate(tt.offer, tt.answer)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseDeflate = %v, want an error %v", err, tt.wantErr)
			}
			if (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
				t.Errorf("ParseDeflate = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// FuzzRead checks that no server octets crash or hang the reader.
func FuzzRead(f *testing.F) {
	f.Add([]byte(frame(0x81, "hi")+frame(0xc1, "\xca\x48\x00")+frame(0x88, closing(1000, "x"))), true)
	f.Add([]byte("\x82\x7f\xff\xff\xff\xff\xff\xff\xff\xff"), false)
	f.Fuzz(func(t *testing.T, give []byte, deflate bool) {
		var d *Deflate
		if deflate {
			d = &Deflate{ClientWindow: _window}
		}
		c, err := New(&script{r: bytes.NewReader(give)}, wiredin.WebSocketStack{
			Ignores: []wiredin.WebSocketFault{wiredin.FaultMasked, wiredin.FaultLength},
		}, d)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadLimit(1 << 16)
		for err == nil {
			_, _, err = c.Read(context.Background())
		}
		c.CloseNow()
	})
}

// script is a connection that says r and hears nothing.
type script struct{ r io.Reader }

func (s *script) Read(p []byte) (int, error)      { return s.r.Read(p) }
func (s *script) Write(p []byte) (int, error)     { return len(p), nil }
func (s *script) WriteLast(p []byte) (int, error) { return len(p), nil }

func (s *script) WritePieces([]byte, []int, bool) error { return nil }
func (s *script) Close() error                          { return nil }
