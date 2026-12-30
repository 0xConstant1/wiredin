package tls

import (
	"io"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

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
				FailureHandshakeEOF: 50, FailureKeyExchangeSignature: 51, FailureUnofferedSuite: 47,
				FailureUnknownCA: 48, FailureCertificateExpired: 45},
			Renegotiation:  RenegOpenSSL,
			HRRCookieAfter: 0x0033,
			DHEMinBits:     2048, DHEMaxBits: 10000,
			Writes:        WriteShaping{HRRCCS: HRRCCSWithHello, LateClientKeys: true},
			NoCloseNotify: true,
			RenegAppData:  true,
			FullRecords:   true,
		}},
		{"SunJSSE25", SunJSSE25(), Stack{
			Alerts: AlertMap{FailureDHEPrimeTooSmall: 47, FailureDHEPrimeTooLarge: 47,
				FailureHandshakeEOF: 40, FailureUnofferedSuite: 47, FailureCloseNotifyInHandshake: 0,
				FailureUnknownCA: 46, FailureCertificateExpired: 45},
			Renegotiation:  RenegSunJSSE,
			HRRCookieAfter: 0x002b,
			DHEMinBits:     1024, DHEMaxBits: 8192,
			SNI:                SNIRequiresDot,
			HelloRecordVersion: VersionTLS12,
			Writes:             WriteShaping{HRRCCS: HRRCCSBeforeFinished, CCSApart: true, KeyExchangeApart: true},
			Resumption:         ResumePerHostPort,
			RenegAppData:       true,
			LateVerify:         LateVerifyName,
			TLS13Padding:       16,
			CloseUserCanceled:  true,
			FullRecords:        true,
			Nagle:              true,
			TicketLifetime:     true,
		}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %+v, want %+v", c.name, c.got, c.want)
		}
	}
}

func TestBrowserStacks(t *testing.T) {
	for _, c := range []struct {
		name string
		got  Stack
		want Stack
	}{
		{"BoringSSL", BoringSSL(), Stack{
			Alerts:               AlertMap{FailureUnofferedSuite: 47},
			Renegotiation:        RenegBoringSSL,
			Writes:               WriteShaping{HRRCCS: HRRCCSWithHello, LateCCS: true},
			Resumption:           ResumePerHostPort,
			NoCloseNotify:        true,
			FalseStart:           true,
			RejectBrainpoolChain: true,
			FullRecords:          true,
		}},
		{"NSS", NSS(), Stack{
			Alerts:         AlertMap{FailureUnofferedSuite: 47},
			Renegotiation:  RenegNSS,
			HRRCookieAfter: 0x000d,
			Writes:         WriteShaping{HRRCCS: HRRCCSWithHello, LateCCS: true},
			Resumption:     ResumePerHostPort,
			RenegAppData:   true,
			FullRecords:    true,

			NoTicketWithPSK: true,
		}},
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

func TestCloseNotify(t *testing.T) {
	p := testpeer.Start(t, nil)
	for _, c := range []struct {
		stack Stack
		want  int
	}{{Stack{}, 1}, {Stack{NoCloseNotify: true}, 0}} {
		spec := handshakeSpec(t, VersionTLS13)
		nc, err := net.Dial("tcp", p.Addr)
		if err != nil {
			t.Fatal(err)
		}
		wl := &uWriteLog{Conn: nc}
		conn := UClientWithStack(wl, peerConfig(p, spec), spec, c.stack)
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		wl.mu.Lock()
		before := len(wl.writes)
		wl.mu.Unlock()
		conn.Close()
		if got := len(wl.writes) - before; got != c.want {
			t.Errorf("NoCloseNotify %v: %d writes on Close, want %d", c.stack.NoCloseNotify, got, c.want)
		}
	}
}

// TestAwaitCloseNotify checks when the socket closes after Close: once the server answers
// its close_notify, or at the limit when the server does not.
func TestAwaitCloseNotify(t *testing.T) {
	p := testpeer.Start(t, nil)
	for _, c := range []struct {
		name   string
		await  time.Duration
		answer bool
	}{
		{"no wait", 0, false},
		{"the server answers", time.Minute, true},
		{"the server does not", 50 * time.Millisecond, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := handshakeSpec(t, VersionTLS13)
			nc, err := net.Dial("tcp", p.Addr)
			if err != nil {
				t.Fatal(err)
			}
			hc := &heldConn{Conn: nc, release: make(chan struct{}), closed: make(chan struct{})}
			conn := UClientWithStack(hc, peerConfig(p, spec), spec, Stack{AwaitCloseNotify: c.await})
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
			hc.hold.Store(true)
			start := time.Now()
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if c.answer {
				select {
				case <-hc.closed:
					t.Fatal("the socket closed before the server answered")
				case <-time.After(20 * time.Millisecond):
				}
				close(hc.release)
			}
			select {
			case <-hc.closed:
			case <-time.After(10 * time.Second):
				t.Fatal("the socket stayed open")
			}
			if d := time.Since(start); !c.answer && d < c.await {
				t.Errorf("the socket closed after %v, before the limit", d)
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil {
				t.Errorf("Read after Close = %d, %v", n, err)
			}
		})
	}
}

// heldConn holds back what the server sends while hold is set, until release or the read
// deadline.
type heldConn struct {
	net.Conn
	hold     atomic.Bool
	deadline atomic.Int64
	release  chan struct{}
	closed   chan struct{}
}

func (c *heldConn) SetReadDeadline(t time.Time) error {
	c.deadline.Store(t.UnixNano())
	return c.Conn.SetReadDeadline(t)
}

func (c *heldConn) Read(p []byte) (int, error) {
	if c.hold.Load() {
		select {
		case <-c.release:
		case <-time.After(time.Until(time.Unix(0, c.deadline.Load()))):
			return 0, os.ErrDeadlineExceeded
		}
	}
	return c.Conn.Read(p)
}

func (c *heldConn) Close() error {
	close(c.closed)
	return c.Conn.Close()
}
