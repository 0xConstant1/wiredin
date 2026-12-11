package tls

import "sync/atomic"

type uFalseStart struct {
	pending atomic.Bool
	hs      *clientHandshakeState // the handshake's rest, until the first Read
	err     error
}

// uFalseStart ends a full TLS 1.2 handshake after the client's Finished when
// the stack False Starts: on the first handshake, with ALPN negotiated and an
// ECDHE AEAD suite, as BoringSSL does. uFinishFalseStart does the rest.
func (c *Conn) uFalseStart(hs *clientHandshakeState) bool {
	if c.u == nil || !c.u.stack.FalseStart || c.u.stack.LateVerify != LateVerifyNone || c.handshakes > 0 || c.clientProtocol == "" ||
		hs.suite.flags&suiteECDHE == 0 || hs.suite.aead == nil {
		return false
	}
	c.u.falseStart.hs = hs
	c.u.falseStart.pending.Store(true)
	c.ekm = ekmFromMasterSecret(c.vers, hs.suite, hs.masterSecret, hs.hello.random, hs.serverHello.random)
	c.isHandshakeComplete.Store(true)
	return true
}

// uFinishFalseStart reads the server's session ticket and Finished that a
// False Start left unread. It mirrors the end of clientHandshakeState.handshake.
func (c *Conn) uFinishFalseStart() error {
	if c.u == nil || !c.u.falseStart.pending.Load() {
		return nil
	}
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()
	fs := &c.u.falseStart
	if fs.hs == nil {
		return fs.err
	}
	hs := fs.hs
	fs.hs = nil
	c.in.Lock()
	defer c.in.Unlock()
	fs.err = func() error {
		if err := hs.readSessionTicket(); err != nil {
			return err
		}
		if err := hs.readFinished(c.serverFinished[:]); err != nil {
			return err
		}
		if err := hs.saveSessionTicket(); err != nil {
			return err
		}
		c.uRememberSession(hs)
		return nil
	}()
	if fs.err == nil {
		fs.pending.Store(false)
	}
	return fs.err
}
