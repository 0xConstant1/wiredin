package tls

import (
	"crypto/rand"
	"io"
	"maps"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"
)

// dotNetLike is OpenSSL 3 as .NET drives it: no alert on EOF and no
// application data kept across a renegotiation.
func dotNetLike() Stack {
	s := OpenSSL3()
	s.Alerts = maps.Clone(s.Alerts)
	delete(s.Alerts, FailureHandshakeEOF)
	s.RenegAppData = false
	s.RenegAppDataAbort = true
	return s
}

// fakeServerHello answers the ClientHello with a ServerHello of vers and
// then tail, like lab ports 8468 and 8469; it returns the client's writes
// after its hello and the bytes they held.
func fakeServerHello(t *testing.T, stack Stack, vers uint16, tail []byte, closeWrite bool) ([][]byte, []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer s.Close()
		s.SetDeadline(time.Now().Add(10 * time.Second))
		rec, err := readRecord(s)
		ch := new(clientHelloMsg)
		if err != nil || !ch.unmarshal(rec[5:]) {
			got <- nil
			return
		}
		suite := TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		if !slices.Contains(ch.cipherSuites, suite) {
			i := slices.IndexFunc(ch.cipherSuites, func(s uint16) bool { return s>>8 == 0xc0 || s == 0xcca8 || s == 0xcca9 })
			if i < 0 {
				got <- nil
				return
			}
			suite = ch.cipherSuites[i]
		}
		sh := &serverHelloMsg{vers: VersionTLS12, random: make([]byte, 32),
			cipherSuite: suite, secureRenegotiationSupported: true}
		rand.Read(sh.random)
		if vers == VersionTLS13 {
			share := make([]byte, 32)
			rand.Read(share)
			sh.cipherSuite, sh.secureRenegotiationSupported, sh.sessionId = TLS_AES_128_GCM_SHA256, false, ch.sessionId
			sh.supportedVersion, sh.serverShare = VersionTLS13, keyShare{group: X25519, data: share}
		}
		msg, _ := sh.marshal()
		s.Write(append([]byte{22, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, append(msg, tail...)...))
		if closeWrite {
			s.(*net.TCPConn).CloseWrite()
		}
		rest, _ := io.ReadAll(s)
		got <- rest
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wl := &uWriteLog{Conn: nc}
	c := UClientWithStack(wl, &Config{ServerName: "example.com", InsecureSkipVerify: true}, handshakeSpec(t, VersionTLS13), stack)
	if err := c.Handshake(); err == nil {
		t.Fatal("handshake succeeded")
	}
	if !closeWrite {
		nc.Close()
	}
	c.Close()
	b := <-got
	wl.mu.Lock()
	defer wl.mu.Unlock()
	return slices.Clone(wl.writes[1:]), b
}

// TestPostServerHelloAlert: OpenSSL holds its handshake keys until its
// second flight, so an alert before it goes in the clear; BoringSSL and NSS
// install them at the ServerHello and hold only the ChangeCipherSpec.
func TestPostServerHelloAlert(t *testing.T) {
	junk := append([]byte{20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 20}, make([]byte, 20)...)
	for _, c := range []struct {
		name   string
		stack  Stack
		writes [][]byte
	}{
		{"OpenSSL3", OpenSSL3(), [][]byte{{21}}},
		{"BoringSSL", BoringSSL(), [][]byte{{23}}},
		{"NSS", NSS(), [][]byte{{23}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if writes, _ := fakeServerHello(t, c.stack, VersionTLS13, junk, false); !reflect.DeepEqual(writes, c.writes) {
				t.Errorf("writes %v, want %v", writes, c.writes)
			}
		})
	}
}

func TestEOFClasses(t *testing.T) {
	closeNotify := []byte{21, 3, 3, 0, 2, 1, 0}
	ccs := []byte{20, 3, 3, 0, 1, 1}
	type w = [][]byte
	for _, c := range []struct {
		name   string
		stack  Stack
		vers   uint16
		writes w
		bytes  []byte // nil: not checked
	}{
		// 8468: a TLS 1.2 ServerHello, then close_notify.
		{"OpenSSL3 close_notify", OpenSSL3(), VersionTLS12, nil, nil},
		{"SunJSSE25 close_notify", SunJSSE25(), VersionTLS12, w{{21}}, []byte{21, 3, 3, 0, 2, 1, 0}},
		{"dotNet close_notify", dotNetLike(), VersionTLS12, nil, nil},
		{"BoringSSL close_notify", BoringSSL(), VersionTLS12, nil, nil},
		{"NSS close_notify", NSS(), VersionTLS12, nil, nil},
		// 8469: a TLS 1.3 ServerHello and ChangeCipherSpec, then FIN.
		{"OpenSSL3 EOF after ServerHello", OpenSSL3(), VersionTLS13, w{{21}}, []byte{21, 3, 3, 0, 2, 2, 50}},
		{"SunJSSE25 EOF after ServerHello", SunJSSE25(), VersionTLS13, w{{20}, {23}}, nil},
		{"dotNet EOF after ServerHello", dotNetLike(), VersionTLS13, nil, nil},
		{"BoringSSL EOF after ServerHello", BoringSSL(), VersionTLS13, nil, nil},
		{"NSS EOF after ServerHello", NSS(), VersionTLS13, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			tail, closeWrite := closeNotify, false
			if c.vers == VersionTLS13 {
				tail, closeWrite = ccs, true
			}
			writes, b := fakeServerHello(t, c.stack, c.vers, tail, closeWrite)
			if len(writes) == 0 {
				writes = nil
			}
			if !reflect.DeepEqual(writes, c.writes) {
				t.Errorf("writes %v, want %v", writes, c.writes)
			}
			if c.bytes != nil && !slices.Equal(b, c.bytes) {
				t.Errorf("sent %x, want %x", b, c.bytes)
			}
		})
	}
}
