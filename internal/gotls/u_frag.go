package tls

// ClientHello fragmentation across records and socket writes.

import "time"

type uFragmentation struct {
	record, segment int
	delay           time.Duration
	left            int  // bytes of the ClientHello still to be put in records
	pending         bool // socket writes carry ClientHello bytes
}

// USetFragmentation splits each ClientHello into handshake records of at
// most recordSize payload bytes, and each socket write that carries
// ClientHello bytes into writes of at most segmentSize bytes, delay apart.
// Zero turns either off.
func (c *Conn) USetFragmentation(recordSize, segmentSize int, delay time.Duration) {
	if c.u == nil {
		return
	}
	c.u.frag = uFragmentation{record: recordSize, segment: segmentSize, delay: delay}
}

// uFragmentHello caps n, the payload of the next record of typ with data
// still to write, for an unprotected ClientHello.
func (c *Conn) uFragmentHello(typ recordType, data []byte, n int) int {
	f := &c.u.frag
	if f.record <= 0 && f.segment <= 0 {
		return n
	}
	if f.left == 0 && typ == recordTypeHandshake && c.out.cipher == nil && uWholeClientHello(data) {
		f.left = len(data)
	}
	if f.left == 0 || len(data) > f.left {
		return n
	}
	if f.record > 0 {
		n = min(n, f.record)
	}
	f.left = len(data) - min(len(data), n)
	f.pending = true
	return n
}

// uWholeClientHello reports whether data is one whole ClientHello message.
func uWholeClientHello(data []byte) bool {
	return len(data) >= 4 && data[0] == typeClientHello &&
		4+(int(data[1])<<16|int(data[2])<<8|int(data[3])) == len(data)
}

// uWrite writes b to the socket, in segments while it carries ClientHello
// bytes.
func (c *Conn) uWrite(b []byte) (int, error) {
	c.uHelloRecordVersion(b)
	if c.u == nil || !c.u.frag.pending || c.u.frag.segment <= 0 {
		return c.conn.Write(b)
	}
	f := &c.u.frag
	if f.left == 0 {
		f.pending = false
	}
	var n int
	for len(b) > 0 {
		if n > 0 && f.delay > 0 {
			time.Sleep(f.delay)
		}
		m, err := c.conn.Write(b[:min(len(b), f.segment)])
		n += m
		if err != nil {
			return n, err
		}
		b = b[m:]
	}
	return n, nil
}

// uHelloRecordVersion puts the stack's HelloRecordVersion in the headers of
// b's records, which are whole, while no version is negotiated.
func (c *Conn) uHelloRecordVersion(b []byte) {
	if c.u == nil || c.u.stack.HelloRecordVersion == 0 || c.vers != 0 || c.quic != nil {
		return
	}
	v := c.u.stack.HelloRecordVersion
	for len(b) >= recordHeaderLen {
		b[1], b[2] = byte(v>>8), byte(v)
		b = b[min(len(b), recordHeaderLen+(int(b[3])<<8|int(b[4]))):]
	}
}
