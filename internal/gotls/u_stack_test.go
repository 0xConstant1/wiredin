package tls

import (
	"io"
	"net"
	"reflect"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func TestBuiltinStacks(t *testing.T) {
	for _, c := range []struct {
		name string
		got  Stack
		want Stack
	}{
		{"OpenSSL3", OpenSSL3(), Stack{
			Alerts: AlertMap{FailureDHEPrimeTooSmall: 40, FailureDHEPrimeTooLarge: 47,
				FailureHandshakeEOF: 50, FailureKeyExchangeSignature: 51, FailureUnofferedSuite: 47},
			Renegotiation:  RenegOpenSSL,
			HRRCookieAfter: 0x0033,
			DHEMinBits:     2048, DHEMaxBits: 10000,
			Writes:      WriteShaping{HRRCCS: HRRCCSWithHello},
			CloseNotify: CloseNotifyNever,
		}},
		{"SunJSSE25", SunJSSE25(), Stack{
			Alerts: AlertMap{FailureDHEPrimeTooSmall: 47, FailureDHEPrimeTooLarge: 47,
				FailureHandshakeEOF: 40, FailureUnofferedSuite: 47},
			Renegotiation:  RenegSunJSSE,
			HRRCookieAfter: 0x002b,
			DHEMinBits:     1024, DHEMaxBits: 8192,
			SNI:        SNIRequiresDot,
			Writes:     WriteShaping{HRRCCS: HRRCCSBeforeFinished, CCSApart: true, KeyExchangeApart: true},
			Resumption: ResumePerHostPort, CloseNotify: CloseNotifyAfterPeer,
		}},
		{"BoringSSL", BoringSSL(), Stack{Resumption: ResumePerHostPort, CloseNotify: CloseNotifyNever}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %+v, want %+v", c.name, c.got, c.want)
		}
	}
}

func TestBuiltinStacksAreCopies(t *testing.T) {
	s := OpenSSL3()
	s.Alerts[FailureHandshakeEOF] = 0
	if got := OpenSSL3().Alerts[FailureHandshakeEOF]; got != 50 {
		t.Fatalf("built-in changed through a copy: %d", got)
	}
}

func TestStackAlert(t *testing.T) {
	var u *uState
	if got := u.alert(FailureHandshakeEOF, alertDecodeError); got != alertDecodeError {
		t.Errorf("nil uState: %v", got)
	}
	u = &uState{stack: SunJSSE25()}
	if got := u.alert(FailureHandshakeEOF, alertDecodeError); got != alertHandshakeFailure {
		t.Errorf("mapped: %v", got)
	}
	if got := u.alert(FailureKeyExchangeSignature, alertIllegalParameter); got != alertIllegalParameter {
		t.Errorf("unmapped: %v", got)
	}
}

// uPeerFIN makes the client's next Read see the peer's FIN.
type uPeerFIN struct {
	*uWriteLog
	fin bool
}

func (c *uPeerFIN) Read(b []byte) (int, error) {
	if c.fin {
		return 0, io.EOF
	}
	return c.uWriteLog.Read(b)
}

func TestCloseNotify(t *testing.T) {
	p := testpeer.Start(t, nil)
	for _, c := range []struct {
		policy CloseNotifyPolicy
		peer   string // "": the client closes first; "alert": the server sends close_notify; "fin": the server only closes
		want   int
	}{
		{CloseNotifyAlways, "", 1}, {CloseNotifyNever, "", 0}, {CloseNotifyAfterPeer, "", 0},
		{CloseNotifyAlways, "alert", 1}, {CloseNotifyNever, "alert", 0}, {CloseNotifyAfterPeer, "alert", 1},
		{CloseNotifyNever, "fin", 0}, {CloseNotifyAfterPeer, "fin", 1},
	} {
		spec := handshakeSpec(t, VersionTLS13)
		nc, err := net.Dial("tcp", p.Addr)
		if err != nil {
			t.Fatal(err)
		}
		wl := &uPeerFIN{uWriteLog: &uWriteLog{Conn: nc}}
		conn := UClientWithStack(wl, peerConfig(p, spec), spec, Stack{CloseNotify: c.policy})
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		switch c.peer {
		case "alert":
			nc.(*net.TCPConn).CloseWrite()
			if _, err := conn.Read(buf); err != io.EOF {
				t.Fatalf("read after the server's close_notify: %v", err)
			}
		case "fin":
			wl.fin = true
			if _, err := conn.Read(buf); err != io.EOF {
				t.Fatalf("read after the server's FIN: %v", err)
			}
		}
		wl.mu.Lock()
		before := len(wl.writes)
		wl.mu.Unlock()
		conn.Close()
		if got := len(wl.writes) - before; got != c.want {
			t.Errorf("policy %d, peer %q: %d writes on Close, want %d", c.policy, c.peer, got, c.want)
		}
	}
}
