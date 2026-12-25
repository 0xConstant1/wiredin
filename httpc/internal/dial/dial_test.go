package dial

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

const (
	_target  = "example.test:443"
	_okReply = "HTTP/1.1 200 Connection established\r\n\r\n"
)

// proxyServer is an HTTP CONNECT proxy: it records each head, answers with reply after
// delay (never, when reply is empty), then echoes what the client sends.
type proxyServer struct {
	addr  string
	heads chan string
	alpn  chan string // the protocol each TLS handshake negotiated
}

func startProxy(t *testing.T, cfg *tls.Config, reply string, delay time.Duration) *proxyServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &proxyServer{
		addr:  ln.Addr().String(),
		heads: make(chan string, 4),
		alpn:  make(chan string, 4),
	}
	serve(t, ln, func(conn net.Conn) {
		if cfg != nil {
			tc := tls.Server(conn, cfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			s.alpn <- tc.ConnectionState().NegotiatedProtocol
			conn = tc
		}
		br := bufio.NewReader(conn)
		var head []byte
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head = append(head, line...)
			if line == "\r\n" {
				break
			}
		}
		s.heads <- string(head)
		if reply == "" {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		time.Sleep(delay)
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
		_, _ = io.Copy(conn, br)
	})
	return s
}

// serve runs handle on each connection ln accepts. Cleanup closes the listener and every
// connection, and waits for all the goroutines.
func serve(t *testing.T, ln net.Listener, handle func(net.Conn)) {
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns []net.Conn
	)
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Go(func() {
				defer conn.Close()
				handle(conn)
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

// selfSigned returns a server config for 127.0.0.1 that offers h2, and a pool trusting it.
func selfSigned(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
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
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	return cfg, pool
}

// chrome is a profile whose hello offers h2 and http/1.1, with the zero HTTP stack.
func chrome(connect wiredin.HeaderTemplate) wiredin.Profile {
	p := wiredin.Chrome()
	p.HTTP = wiredin.HTTPStack{H1: wiredin.H1Stack{Connect: connect}}
	return p
}

func proxyURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func timeoutCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// echo checks that conn reaches the proxy's echo, so it is the open tunnel.
func echo(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read through tunnel: %v", err)
	}
	if string(got) != "ping" {
		t.Errorf("tunnel echoed %q, want %q", got, "ping")
	}
}

func TestConnectTunnel(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	serverTLS, roots := selfSigned(t)
	curl := wiredin.HeaderTemplate{
		{Name: "Host", Kind: wiredin.FieldComputed},
		{Name: "Proxy-Authorization", Kind: wiredin.FieldComputed},
		{Name: "User-Agent", Value: "curl/8.5.0", Kind: wiredin.FieldDefault},
		{Name: "Proxy-Connection", Value: "Keep-Alive", Kind: wiredin.FieldDefault},
	}
	agentOnly := wiredin.HeaderTemplate{
		{Name: "User-Agent", Value: "agent", Kind: wiredin.FieldDefault},
	}

	tests := []struct {
		name      string
		serverTLS *tls.Config
		scheme    string
		user      string
		connect   wiredin.HeaderTemplate
		wantHead  string
	}{
		{
			name:     "http no auth",
			scheme:   "http",
			wantHead: "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
		},
		{
			name:   "http auth",
			scheme: "http",
			user:   "user:pass@",
			wantHead: "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n" +
				"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
		},
		{
			name:      "https no auth",
			serverTLS: serverTLS,
			scheme:    "https",
			wantHead:  "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
		},
		{
			name:      "https auth",
			serverTLS: serverTLS,
			scheme:    "https",
			user:      "user:pass@",
			wantHead: "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n" +
				"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
		},
		{
			name:    "curl template",
			scheme:  "http",
			user:    "user:pass@",
			connect: curl,
			wantHead: "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n" +
				"Proxy-Authorization: Basic dXNlcjpwYXNz\r\nUser-Agent: curl/8.5.0\r\n" +
				"Proxy-Connection: Keep-Alive\r\n\r\n",
		},
		{
			name:    "template naming neither computed field",
			scheme:  "http",
			user:    "user:pass@",
			connect: agentOnly,
			wantHead: "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n" +
				"User-Agent: agent\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
		},
		{
			name:   "empty password",
			scheme: "http",
			user:   "user@",
			wantHead: "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n" +
				"Proxy-Authorization: Basic dXNlcjo=\r\n\r\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startProxy(t, tt.serverTLS, _okReply, 0)
			c := &Config{Profile: chrome(tt.connect), TLS: &tls.Config{RootCAs: roots}}
			u := proxyURL(t, tt.scheme+"://"+tt.user+s.addr)

			conn, err := c.Dial(timeoutCtx(t), _target, u, nil)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer conn.Close()
			echo(t, conn)
			if got := <-s.heads; got != tt.wantHead {
				t.Errorf("head =\n%q\nwant\n%q", got, tt.wantHead)
			}
		})
	}
}

func TestConnectTLSOffersNoALPN(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	serverTLS, roots := selfSigned(t)
	s := startProxy(t, serverTLS, _okReply, 0)
	c := &Config{Profile: chrome(nil), TLS: &tls.Config{RootCAs: roots}}

	conn, err := c.Dial(timeoutCtx(t), _target, proxyURL(t, "https://"+s.addr), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if got := <-s.alpn; got != "" {
		t.Errorf("proxy negotiated ALPN %q, want none offered", got)
	}
}

func TestConnectRefused(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	tests := []struct {
		name  string
		reply string
		want  wire.ProxyError
	}{
		{
			name:  "forbidden",
			reply: "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
			want:  wire.ProxyError{StatusCode: 403, Status: "Forbidden"},
		},
		{
			name: "auth required",
			reply: "HTTP/1.1 407 Proxy Authentication Required\r\n" +
				"Proxy-Authenticate: Basic realm=\"p\"\r\nContent-Length: 0\r\n\r\n",
			want: wire.ProxyError{StatusCode: 407, Status: "Proxy Authentication Required"},
		},
		{
			name:  "other 2xx",
			reply: "HTTP/1.1 204 No Content\r\n\r\n",
			want:  wire.ProxyError{StatusCode: 204, Status: "No Content"},
		},
		{
			name:  "no reason phrase",
			reply: "HTTP/1.0 502\r\n\r\n",
			want:  wire.ProxyError{StatusCode: 502},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startProxy(t, nil, tt.reply, 0)
			c := &Config{Profile: chrome(nil)}

			_, err := c.Dial(timeoutCtx(t), _target, proxyURL(t, "http://"+s.addr), nil)
			var pe *wire.ProxyError
			if !errors.As(err, &pe) {
				t.Fatalf("Dial error = %v, want a *wire.ProxyError", err)
			}
			if *pe != tt.want {
				t.Errorf("ProxyError = %+v, want %+v", *pe, tt.want)
			}
		})
	}
}

func TestConnectBadAnswer(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	tests := []struct {
		name  string
		reply string
	}{
		{name: "bytes after the 200", reply: _okReply + "early"},
		{name: "malformed status line", reply: "HTTP/1.1 OK\r\n\r\n"},
		{name: "not HTTP/1", reply: "SSH-2.0-OpenSSH\r\n\r\n"},
		{name: "head never ends", reply: "HTTP/1.1 200 OK\r\nX: y\r\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startProxy(t, nil, tt.reply, 0)
			c := &Config{Profile: chrome(nil)}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()

			conn, err := c.Dial(ctx, _target, proxyURL(t, "http://"+s.addr), nil)
			if err == nil {
				conn.Close()
				t.Fatal("Dial succeeded, want an error")
			}
		})
	}
}

func TestConnectHeadTooLarge(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	big := make([]byte, _maxHeadBytes)
	for i := range big {
		big[i] = 'a'
	}
	s := startProxy(t, nil, "HTTP/1.1 200 OK\r\nX: "+string(big)+"\r\n\r\n", 0)
	c := &Config{Profile: chrome(nil)}

	_, err := c.Dial(timeoutCtx(t), _target, proxyURL(t, "http://"+s.addr), nil)
	if !errors.Is(err, errHeadTooLarge) {
		t.Errorf("Dial error = %v, want %v", err, errHeadTooLarge)
	}
}

func TestConnectCancel(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	s := startProxy(t, nil, "", 0)
	c := &Config{Profile: chrome(nil)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	u := proxyURL(t, "http://"+s.addr)
	errc := make(chan error, 1)
	go func() {
		conn, err := c.Dial(ctx, _target, u, nil)
		if err == nil {
			conn.Close()
		}
		errc <- err
	}()
	<-s.heads
	cancel()
	// The proxy never answers, so only the cancel can end Dial; the server's cleanup
	// closes the conn and ends the goroutine if it does not.
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Dial error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Dial did not return after cancel")
	}
}

// TestConnectTLSHandshakeTimeout: when ctx's deadline passes in the TLS handshake with the
// proxy, the client sends what its profile's client sends on a handshake timeout.
func TestConnectTLSHandshakeTimeout(t *testing.T) {
	okhttp, err := wiredin.Preset("okhttp-jvm-25")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		profile wiredin.Profile
		want    []byte // what follows the ClientHello
	}{
		{name: "chrome", profile: chrome(nil)},
		{
			name:    "okhttp-jvm-25",
			profile: okhttp,
			want:    []byte("\x15\x03\x03\x00\x02\x01\x5a\x15\x03\x03\x00\x02\x01\x00"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() { goleak.VerifyNone(t) })
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			sent := make(chan []byte, 1)
			serve(t, ln, func(conn net.Conn) {
				b, _ := io.ReadAll(conn)
				sent <- b
			})

			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			c := &Config{Profile: tt.profile}
			_, err = c.Dial(ctx, _target, proxyURL(t, "https://"+ln.Addr().String()), nil)
			var he *HandshakeError
			if !errors.As(err, &he) || he.Err != context.DeadlineExceeded {
				t.Errorf("Dial error = %v, want a HandshakeError of context.DeadlineExceeded", err)
			}

			b := <-sent
			hello := 5 + int(binary.BigEndian.Uint16(b[3:]))
			if got := b[hello:]; !bytes.Equal(got, tt.want) {
				t.Errorf("after the ClientHello the proxy read %x, want %x", got, tt.want)
			}
		})
	}
}

func TestConnectTimeoutBoundsOnlyTheDial(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	s := startProxy(t, nil, _okReply, 300*time.Millisecond)
	c := &Config{Profile: chrome(nil), Timeout: 50 * time.Millisecond}

	conn, err := c.Dial(timeoutCtx(t), _target, proxyURL(t, "http://"+s.addr), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	conn.Close()
}

func TestConnectUntrustedProxy(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	serverTLS, _ := selfSigned(t)
	s := startProxy(t, serverTLS, _okReply, 0)
	c := &Config{Profile: chrome(nil), TLS: &tls.Config{RootCAs: x509.NewCertPool()}}

	_, err := c.Dial(timeoutCtx(t), _target, proxyURL(t, "https://"+s.addr), nil)
	var uae x509.UnknownAuthorityError
	if !errors.As(err, &uae) {
		t.Errorf("Dial error = %v, want an x509.UnknownAuthorityError", err)
	}
}

// socksRequest is what the SOCKS5 server was asked for.
type socksRequest struct {
	user, pass string
	addrType   byte
	target     string
}

// startSOCKS runs a SOCKS5 server that asks for user and password when user is set, and
// echoes through every tunnel it opens.
func startSOCKS(t *testing.T, user string) (string, <-chan socksRequest) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reqs := make(chan socksRequest, 4)
	serve(t, ln, func(conn net.Conn) {
		var req socksRequest
		read := func(n int) []byte {
			b := make([]byte, n)
			if _, err := io.ReadFull(conn, b); err != nil {
				return nil
			}
			return b
		}
		hello := read(2)
		if hello == nil || read(int(hello[1])) == nil {
			return
		}
		if user == "" {
			_, _ = conn.Write([]byte{5, 0})
		} else {
			_, _ = conn.Write([]byte{5, 2})
			ver := read(2)
			if ver == nil {
				return
			}
			req.user = string(read(int(ver[1])))
			plen := read(1)
			if plen == nil {
				return
			}
			req.pass = string(read(int(plen[0])))
			_, _ = conn.Write([]byte{1, 0})
		}
		head := read(4)
		if head == nil {
			return
		}
		req.addrType = head[3]
		var host string
		switch head[3] {
		case 1:
			host = net.IP(read(4)).String()
		case 3:
			n := read(1)
			if n == nil {
				return
			}
			host = string(read(int(n[0])))
		case 4:
			host = net.IP(read(16)).String()
		}
		port := read(2)
		if port == nil {
			return
		}
		req.target = net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1])))
		reqs <- req
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		_, _ = io.Copy(conn, conn)
	})
	return ln.Addr().String(), reqs
}

func TestSOCKS5(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	tests := []struct {
		name     string
		scheme   string
		userinfo string
		want     socksRequest
	}{
		{
			name:   "socks5",
			scheme: "socks5",
			want:   socksRequest{addrType: 3, target: _target},
		},
		{
			name:   "socks5h",
			scheme: "socks5h",
			want:   socksRequest{addrType: 3, target: _target},
		},
		{
			name:     "socks5 auth",
			scheme:   "socks5",
			userinfo: "user:pass@",
			want:     socksRequest{user: "user", pass: "pass", addrType: 3, target: _target},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, reqs := startSOCKS(t, tt.want.user)
			u := proxyURL(t, tt.scheme+"://"+tt.userinfo+addr)
			c := &Config{Profile: chrome(nil)}

			conn, err := c.Dial(timeoutCtx(t), _target, u, nil)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer conn.Close()
			echo(t, conn)
			if got := <-reqs; got != tt.want {
				t.Errorf("SOCKS request = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// recordingDialer records each address it dials, fails those in fail, and calls onDial
// first when set.
type recordingDialer struct {
	fail    map[string]error
	failAll error
	onDial  func()
	dialed  []string
}

func (d *recordingDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.dialed = append(d.dialed, address)
	if d.onDial != nil {
		d.onDial()
	}
	if d.failAll != nil {
		return nil, d.failAll
	}
	if err := d.fail[address]; err != nil {
		return nil, err
	}
	conn, peer := net.Pipe()
	peer.Close()
	return conn, nil
}

var (
	errFirst  = errors.New("first refused")
	errSecond = errors.New("second refused")
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func TestPinnedAddresses(t *testing.T) {
	tests := []struct {
		name       string
		give       []netip.Addr
		fail       map[string]error
		wantDialed []string
	}{
		{
			name:       "none dials the target",
			wantDialed: []string{_target},
		},
		{
			name:       "first answers",
			give:       addrs("192.0.2.1", "192.0.2.2"),
			wantDialed: []string{"192.0.2.1:443"},
		},
		{
			name:       "second answers",
			give:       addrs("192.0.2.1", "2001:db8::2"),
			fail:       map[string]error{"192.0.2.1:443": errFirst},
			wantDialed: []string{"192.0.2.1:443", "[2001:db8::2]:443"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &recordingDialer{fail: tt.fail}
			c := &Config{Dialer: d}

			conn, err := c.Dial(context.Background(), _target, nil, tt.give)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			conn.Close()
			if !slices.Equal(d.dialed, tt.wantDialed) {
				t.Errorf("dialed %q, want %q", d.dialed, tt.wantDialed)
			}
		})
	}
}

func TestPinnedAddressesAllFail(t *testing.T) {
	d := &recordingDialer{fail: map[string]error{
		"192.0.2.1:443": errFirst,
		"192.0.2.2:443": errSecond,
	}}
	c := &Config{Dialer: d}

	_, err := c.Dial(context.Background(), _target, nil, addrs("192.0.2.1", "192.0.2.2"))
	if !errors.Is(err, errFirst) {
		t.Errorf("Dial error = %v, want the first address's", err)
	}
	if want := []string{"192.0.2.1:443", "192.0.2.2:443"}; !slices.Equal(d.dialed, want) {
		t.Errorf("dialed %q, want %q", d.dialed, want)
	}
}

func TestPinnedAddressesStopWhenCtxEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &recordingDialer{failAll: errFirst, onDial: cancel}
	c := &Config{Dialer: d}

	_, err := c.Dial(ctx, _target, nil, addrs("192.0.2.1", "192.0.2.2"))
	if !errors.Is(err, errFirst) {
		t.Errorf("Dial error = %v, want the first address's", err)
	}
	if want := []string{"192.0.2.1:443"}; !slices.Equal(d.dialed, want) {
		t.Errorf("dialed %q, want %q", d.dialed, want)
	}
}

func TestProxyDefaultPorts(t *testing.T) {
	tests := []struct {
		give string
		want string
	}{
		{give: "http://proxy.test", want: "proxy.test:80"},
		{give: "https://proxy.test", want: "proxy.test:443"},
		{give: "socks5://proxy.test", want: "proxy.test:1080"},
		{give: "socks5h://proxy.test", want: "proxy.test:1080"},
		{give: "http://[2001:db8::1]", want: "[2001:db8::1]:80"},
		{give: "http://proxy.test:3128", want: "proxy.test:3128"},
	}

	for _, tt := range tests {
		t.Run(tt.give, func(t *testing.T) {
			d := &recordingDialer{failAll: errFirst}
			c := &Config{Dialer: d}

			_, err := c.Dial(context.Background(), _target, proxyURL(t, tt.give), nil)
			if !errors.Is(err, errFirst) {
				t.Errorf("Dial error = %v, want %v", err, errFirst)
			}
			if want := []string{tt.want}; !slices.Equal(d.dialed, want) {
				t.Errorf("dialed %q, want %q", d.dialed, want)
			}
		})
	}
}

func TestDialRejects(t *testing.T) {
	tests := []struct {
		name  string
		proxy string
		addrs []netip.Addr
	}{
		{name: "pinned with proxy", proxy: "http://proxy.test", addrs: addrs("192.0.2.1")},
		{name: "unknown scheme", proxy: "ftp://proxy.test"},
		{name: "no host", proxy: "http://:8080"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &recordingDialer{}
			c := &Config{Dialer: d}

			_, err := c.Dial(context.Background(), _target, proxyURL(t, tt.proxy), tt.addrs)
			if err == nil {
				t.Error("Dial succeeded, want an error")
			}
			if len(d.dialed) != 0 {
				t.Errorf("dialed %q, want nothing", d.dialed)
			}
		})
	}
}

func TestDialTimeout(t *testing.T) {
	block := dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	c := &Config{Dialer: block, Timeout: 20 * time.Millisecond}

	_, err := c.Dial(context.Background(), _target, nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Dial error = %v, want context.DeadlineExceeded", err)
	}
}

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestDialRefusedIsOpError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	_, err = (&Config{}).Dial(context.Background(), addr, nil, nil)
	var oe *net.OpError
	if !errors.As(err, &oe) {
		t.Errorf("Dial error = %v, want a *net.OpError", err)
	}
}

func TestDefaultDialerKeepAlive(t *testing.T) {
	tests := []struct {
		name string
		give wiredin.ConnPolicy
		want net.Dialer
	}{
		{name: "zero sends no probes", want: net.Dialer{KeepAlive: -1}},
		{
			name: "profile's period for idle and interval",
			give: wiredin.ConnPolicy{TCPKeepAlive: 10 * time.Second},
			want: net.Dialer{KeepAliveConfig: net.KeepAliveConfig{
				Enable: true, Idle: 10 * time.Second, Interval: 10 * time.Second,
			}},
		},
		{
			name: "a client's own retry interval",
			give: wiredin.ConnPolicy{
				TCPKeepAlive: 10 * time.Second, ProbeInterval: time.Second,
			},
			want: net.Dialer{KeepAliveConfig: net.KeepAliveConfig{
				Enable: true, Idle: 10 * time.Second, Interval: time.Second,
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := defaultDialer(tt.give)
			if d.KeepAlive != tt.want.KeepAlive || d.KeepAliveConfig != tt.want.KeepAliveConfig {
				t.Errorf("KeepAlive, KeepAliveConfig = %v, %+v, want %v, %+v",
					d.KeepAlive, d.KeepAliveConfig, tt.want.KeepAlive, tt.want.KeepAliveConfig)
			}
		})
	}
}

func TestHandshakeErrorMarksOnlyTheProxyHandshake(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	refusing := startProxy(t, nil, "HTTP/1.1 403 Forbidden\r\n\r\n", 0)
	socks, _ := startSOCKS(t, "user")
	tests := []struct {
		name      string
		proxy     string
		handshake bool
	}{
		{name: "http proxy down", proxy: "http://" + dead},
		{name: "socks5 proxy down", proxy: "socks5://" + dead},
		{name: "http proxy refuses", proxy: "http://" + refusing.addr, handshake: true},
		{name: "socks5 wants a password", proxy: "socks5://" + socks, handshake: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := (&Config{}).Dial(timeoutCtx(t), _target, proxyURL(t, tt.proxy), nil)
			var he *HandshakeError
			if got := errors.As(err, &he); got != tt.handshake {
				t.Errorf("Dial error = %v; HandshakeError %v, want %v", err, got, tt.handshake)
			}
			var oe *net.OpError
			if !tt.handshake && !errors.As(err, &oe) {
				t.Errorf("Dial error = %v, want a *net.OpError", err)
			}
		})
	}
}
