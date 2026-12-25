package tls

import (
	"errors"
	"io"
	"strings"
)

// uKeyExchangeAlert is the alert for a ServerKeyExchange error.
func (c *Conn) uKeyExchangeAlert(err error, def alert) alert {
	var se *dheSizeError
	if errors.As(err, &se) {
		return se.alert
	}
	// Go's ECDHE check and ours share this message.
	if strings.HasPrefix(err.Error(), "tls: invalid signature by the server certificate") {
		return c.u.alert(FailureKeyExchangeSignature, def)
	}
	return def
}

// uHandshakeFailed sends the stack's alert when the server closed mid-handshake
// and no alert went out before. c.in is locked.
func (c *Conn) uHandshakeFailed(err error) {
	if c.u == nil || !c.isClient || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return
	}
	if !(errors.Is(c.in.err, io.EOF) || errors.Is(c.in.err, io.ErrUnexpectedEOF)) {
		return
	}
	c.out.Lock()
	sent := c.out.err != nil
	c.out.Unlock()
	if sent {
		return
	}
	kind := FailureHandshakeEOF
	if c.u.peerClosed.Load() {
		kind = FailureCloseNotifyInHandshake
	}
	if a, ok := c.u.stack.Alerts[kind]; ok {
		c.sendAlert(alert(a))
	}
}

// uPeerClosed is the error for the server's close_notify.
func (c *Conn) uPeerClosed() error {
	if c.u != nil {
		c.u.peerClosed.Store(true)
	}
	return io.EOF
}

// uUnusableGroupAlert is the alert for a ServerHello key share in a group we
// cannot use: one of our GREASE groups is the server's error, as BoringSSL
// sees it.
func uUnusableGroupAlert(g CurveID) alert {
	if isGREASEValue(uint16(g)) {
		return alertIllegalParameter
	}
	return alertInternalError
}

// uFail sends a and fails the connection with msg. c.in is locked.
func (c *Conn) uFail(a alert, msg string) {
	c.in.setErrorLocked(&uAlertError{alert: c.sendAlert(a), msg: msg})
}

type uAlertError struct {
	alert error
	msg   string
}

func (e *uAlertError) Error() string { return e.msg }
func (e *uAlertError) Unwrap() error { return e.alert }
