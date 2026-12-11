package wiredin

import gotls "github.com/0xConstant1/wiredin/internal/gotls"

// Handoff is a TLS 1.3 connection's record layer state, for a kernel or
// custom record layer to carry on: traffic secrets, sequence numbers, how the
// stack sizes and pads records and which alerts it closes with, and the bytes
// the connection had read but not returned. Conn is the socket.
type Handoff = gotls.Handoff

// ErrHandedOff is returned by Read, Write and Close after Handoff.
var ErrHandedOff = gotls.ErrHandedOff

// Handoff stops c and returns its record layer state. It needs a completed
// TLS 1.3 handshake and no buffered write. Afterwards Read, Write and Close
// return ErrHandedOff, and Close leaves the socket open.
func (c *UConn) Handoff() (*Handoff, error) {
	h, err := c.conn.UHandoff()
	if err != nil {
		return nil, err
	}
	c.handedOff.Store(true)
	return h, nil
}

// TrafficKeys derives the AEAD key and IV a TLS 1.3 cipher suite uses with a
// traffic secret.
func TrafficKeys(suite uint16, secret []byte) (key, iv []byte, err error) {
	return gotls.UTrafficKeys(suite, secret)
}
