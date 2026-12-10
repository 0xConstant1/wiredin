package tls

import (
	"crypto/ecdh"
	"errors"
	"io"
	"slices"
)

// USessionIDFunc returns the 32-byte session ID of a ClientHello, given its
// random, the message with its session ID zeroed, and ECDH with the hello's
// X25519 key share.
type USessionIDFunc func(random, raw []byte, ecdhFn func(*ecdh.PublicKey) ([]byte, error)) ([]byte, error)

// USetSessionID has f choose the session ID of the first ClientHello.
func (c *Conn) USetSessionID(f USessionIDFunc) {
	c.u.sessionID = f
}

// uSessionID applies the session ID hook to the first ClientHello, which
// must offer neither a session nor ECH: their binders and outer hello cover
// the session ID.
func (c *Conn) uSessionID(hello *clientHelloMsg, session *SessionState, ech *echClientContext) error {
	// A TLS 1.2 server echoes the session ID to say it resumed a ticket.
	if c.u != nil && len(hello.sessionTicket) > 0 && len(hello.sessionId) == 0 && c.quic == nil {
		hello.sessionId = make([]byte, 32)
		if _, err := io.ReadFull(c.config.rand(), hello.sessionId); err != nil {
			return err
		}
	}
	if c.u == nil || c.u.sessionID == nil || c.handshakes > 0 {
		return nil
	}
	switch {
	case session != nil:
		return errors.New("tls: a session ID hook cannot be used while resuming a session")
	case ech != nil:
		return errors.New("tls: a session ID hook cannot be used with ECH")
	case len(hello.sessionId) != 32:
		return errors.New("tls: a session ID hook needs a 32-byte session ID")
	}
	hello.sessionId = make([]byte, 32)
	raw, err := hello.marshal()
	if err != nil {
		return err
	}
	sid, err := c.u.sessionID(slices.Clone(hello.random), raw, c.uX25519)
	if err != nil {
		return err
	}
	if len(sid) != 32 {
		return errors.New("tls: the session ID hook returned a session ID that is not 32 bytes")
	}
	hello.sessionId = slices.Clone(sid)
	return nil
}

// uX25519 is ECDH with the hello's X25519 share, or else with the X25519
// part of its X25519MLKEM768 share.
func (c *Conn) uX25519(peer *ecdh.PublicKey) ([]byte, error) {
	k := c.u.keys[X25519]
	if k == nil {
		k = c.u.keys[X25519MLKEM768]
	}
	if k == nil || k.ecdhe == nil || k.ecdhe.Curve() != ecdh.X25519() {
		return nil, errors.New("tls: the ClientHello offers no X25519 key share")
	}
	return k.ecdhe.ECDH(peer)
}

// uSent keeps the ClientHello the handshake sent.
func (c *Conn) uSent(msg []byte) {
	if c.u != nil && c.isClient && len(msg) > 0 && msg[0] == typeClientHello {
		c.u.clientHello = slices.Clone(msg)
	}
}

// uTranscriptHello starts the transcript with the ClientHello the handshake
// sent, instead of marshalling the hello again.
func (hs *clientHandshakeStateTLS13) uTranscriptHello() error {
	if u := hs.c.u; u != nil && u.clientHello != nil {
		hs.transcript.Write(u.clientHello)
		return nil
	}
	return transcriptMsg(hs.hello, hs.transcript)
}

// UHandshakeHellos returns the last ClientHello sent and the last ServerHello
// received while a handshake runs; both are nil outside one.
func (c *Conn) UHandshakeHellos() (clientHello, serverHello []byte) {
	if c.u == nil {
		return nil, nil
	}
	return c.u.clientHello, c.u.serverHello
}

// uHandshakeEnded drops the handshake's hellos and sends the stack's alert
// for a failure. c.in is locked.
func (c *Conn) uHandshakeEnded(err error) {
	if c.u != nil {
		c.u.clientHello, c.u.serverHello = nil, nil
	}
	c.uDropKeyShares()
	c.uHandshakeFailed(err)
}
