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

func (c *Conn) uCCSApart() error         { return c.uWriteApart(c.uWrites().CCSApart) }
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
