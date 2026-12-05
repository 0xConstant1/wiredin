package tls

import (
	"reflect"
	"testing"
)

func TestBuiltinStacks(t *testing.T) {
	for _, c := range []struct {
		name string
		got  Stack
		want Stack
	}{
		{"OpenSSL3", OpenSSL3(), Stack{
			Alerts: AlertMap{FailureDHEPrimeTooSmall: 40, FailureDHEPrimeTooLarge: 47,
				FailureHandshakeEOF: 50, FailureKeyExchangeSignature: 51},
			Renegotiation:  RenegOpenSSL,
			HRRCookieAfter: 0x0033,
			DHEMinBits:     2048, DHEMaxBits: 10000,
			Writes: WriteShaping{HRRCCS: HRRCCSWithHello},
		}},
		{"SunJSSE25", SunJSSE25(), Stack{
			Alerts: AlertMap{FailureDHEPrimeTooSmall: 47, FailureDHEPrimeTooLarge: 47,
				FailureHandshakeEOF: 40},
			Renegotiation:  RenegSunJSSE,
			HRRCookieAfter: 0x002b,
			DHEMinBits:     1024, DHEMaxBits: 8192,
			SNI:    SNIRequiresDot,
			Writes: WriteShaping{HRRCCS: HRRCCSBeforeFinished, CCSApart: true, KeyExchangeApart: true},
		}},
		{"BoringSSL", BoringSSL(), Stack{}},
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
