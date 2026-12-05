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

// uHandshakeFailed sends the stack's alert when the server closed mid-handshake.
func (c *Conn) uHandshakeFailed(err error) {
	if c.u == nil || !c.isClient || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return
	}
	if a, ok := c.u.stack.Alerts[FailureHandshakeEOF]; ok {
		c.sendAlert(alert(a))
	}
}
