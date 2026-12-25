package tls

func (c *Conn) uWrites() WriteShaping {
	if c.u == nil {
		return WriteShaping{}
	}
	return c.u.stack.Writes
}

// uHRRChangeCipherSpec sends the compatibility ChangeCipherSpec after a
// HelloRetryRequest where the stack does.
func (hs *clientHandshakeStateTLS13) uHRRChangeCipherSpec() error {
	switch hs.c.uWrites().HRRCCS {
	case HRRCCSWithHello:
		hs.c.buffering = true
	case HRRCCSBeforeFinished:
		return nil
	}
	return hs.sendDummyChangeCipherSpec()
}

func (c *Conn) uNagle() bool { return c.u != nil && c.u.nagle }

func (c *Conn) uCCSApart() error { return c.uWriteApart(c.uWrites().CCSApart) }

// uSendDummyChangeCipherSpec sends the compatibility ChangeCipherSpec after
// the ServerHello, in a write of its own where the stack does, or leaves it
// for the second flight.
func (hs *clientHandshakeStateTLS13) uSendDummyChangeCipherSpec() error {
	if w := hs.c.uWrites(); w.LateClientKeys || w.LateCCS {
		return nil
	}
	if err := hs.sendDummyChangeCipherSpec(); err != nil {
		return err
	}
	return hs.c.uCCSApart()
}

// uSetClientHandshakeSecret installs the client's handshake keys, or holds
// them for the second flight so alerts before it go in the clear.
func (hs *clientHandshakeStateTLS13) uSetClientHandshakeSecret(secret []byte) {
	c := hs.c
	if c.quic == nil && c.uWrites().LateClientKeys {
		c.u.lateSecret = secret
		return
	}
	c.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, secret)
}

// uSecondFlight readies the client's second flight: the held
// ChangeCipherSpec and keys, and the writes before it.
func (hs *clientHandshakeStateTLS13) uSecondFlight() error {
	c := hs.c
	if c.u != nil && c.u.lateSecret != nil {
		if err := hs.sendDummyChangeCipherSpec(); err != nil {
			return err
		}
		c.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, c.u.lateSecret)
		c.u.lateSecret = nil
	} else if c.uWrites().LateCCS {
		if err := hs.uPlainChangeCipherSpec(); err != nil {
			return err
		}
	}
	return c.uCCSApart()
}

// uPlainChangeCipherSpec sends the compatibility ChangeCipherSpec, which
// TLS 1.3 never encrypts, after the handshake keys are installed.
func (hs *clientHandshakeStateTLS13) uPlainChangeCipherSpec() error {
	c := hs.c
	if c.quic != nil || hs.sentDummyCCS {
		return nil
	}
	hs.sentDummyCCS = true
	c.out.Lock()
	defer c.out.Unlock()
	_, err := c.write([]byte{byte(recordTypeChangeCipherSpec), 3, 3, 0, 1, 1})
	return err
}
func (c *Conn) uKeyExchangeApart() error { return c.uWriteApart(c.uWrites().KeyExchangeApart) }

// uWriteApart writes out what is buffered and keeps buffering.
func (c *Conn) uWriteApart(apart bool) error {
	if !apart || len(c.sendBuf) == 0 {
		return nil
	}
	if _, err := c.flush(); err != nil {
		return err
	}
	c.buffering = true
	return nil
}
