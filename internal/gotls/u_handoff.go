package tls

// Handing a TLS 1.3 connection's record layer to the caller.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
)

var ErrHandedOff = errors.New("wiredin: connection handed off")

// Handoff is a TLS 1.3 connection's record layer state at a handoff.
type Handoff struct {
	Version, CipherSuite    uint16
	ReadSecret, WriteSecret []byte // current traffic secrets
	ReadSeq, WriteSeq       uint64 // the next records' sequence numbers
	Buffered                []byte // decrypted application data not yet read
	Unread                  []byte // bytes read from Conn but not yet decrypted
	PendingHandshake        []byte // a post-handshake message read in part
	// How the stack writes records: each padded with WritePadding zero bytes
	// (Stack.TLS13Padding) and carrying at most MaxWritePayload bytes of
	// content, which leaves room for the padding and keeps to the server's
	// record_size_limit. FullRecords fills records to that from the first
	// write on (Stack.FullRecords, Config.DynamicRecordSizingDisabled), where
	// Go starts with small ones.
	WritePadding    int
	MaxWritePayload int
	FullRecords     bool
	// CloseAlerts are the warning alerts the stack sends on close, in order:
	// none, close_notify, or user_canceled then close_notify
	// (Stack.CloseUserCanceled), which drops user_canceled once the server
	// has sent close_notify. None after CloseWrite.
	CloseAlerts []uint8
	Conn        net.Conn
}

// UHandoff stops c and returns its record layer state. Afterwards Read and
// Write return ErrHandedOff. It needs a completed TLS 1.3 handshake, no
// buffered write and a non-QUIC connection.
func (c *Conn) UHandoff() (*Handoff, error) {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()
	c.in.Lock()
	defer c.in.Unlock()
	c.out.Lock()
	defer c.out.Unlock()
	switch {
	case errors.Is(c.out.err, ErrHandedOff):
		return nil, errors.New("wiredin: connection already handed off")
	case !c.isHandshakeComplete.Load():
		return nil, errors.New("wiredin: handoff before the handshake")
	case c.quic != nil:
		return nil, errors.New("wiredin: handoff of a QUIC connection")
	case c.vers != VersionTLS13:
		return nil, errors.New("wiredin: handoff needs TLS 1.3")
	case len(c.sendBuf) > 0:
		return nil, errors.New("wiredin: handoff with a buffered write")
	case c.in.err != nil:
		return nil, c.in.err
	case c.out.err != nil:
		return nil, c.out.err
	}
	var closeAlerts []uint8
	if !c.closeNotifySent && c.uCloseNotify() {
		closeAlerts = []uint8{uint8(alertCloseNotify)}
		if c.u != nil && c.u.stack.CloseUserCanceled {
			closeAlerts = []uint8{uint8(alertUserCanceled), uint8(alertCloseNotify)}
		}
	}
	h := &Handoff{
		Version:          c.vers,
		CipherSuite:      c.cipherSuite,
		ReadSecret:       bytes.Clone(c.in.trafficSecret),
		WriteSecret:      bytes.Clone(c.out.trafficSecret),
		ReadSeq:          binary.BigEndian.Uint64(c.in.seq[:]),
		WriteSeq:         binary.BigEndian.Uint64(c.out.seq[:]),
		Buffered:         make([]byte, c.input.Len()),
		Unread:           bytes.Clone(c.rawInput.Bytes()),
		PendingHandshake: bytes.Clone(c.hand.Bytes()),
		WritePadding:     c.out.uPad,
		MaxWritePayload:  c.uMaxPayload(recordTypeApplicationData, nil, maxPlaintext),
		FullRecords:      c.config.DynamicRecordSizingDisabled || c.uFullRecords(),
		CloseAlerts:      closeAlerts,
		Conn:             c.conn,
	}
	c.input.Read(h.Buffered)
	c.input.Reset(nil)
	c.rawInput.Reset()
	c.hand.Reset()
	c.in.setErrorLocked(ErrHandedOff)
	c.out.setErrorLocked(ErrHandedOff)
	return h, nil
}

// UTrafficKeys derives the key and IV a TLS 1.3 suite uses with secret.
func UTrafficKeys(suite uint16, secret []byte) (key, iv []byte, err error) {
	s := cipherSuiteTLS13ByID(suite)
	if s == nil {
		return nil, nil, errors.New("wiredin: not a TLS 1.3 cipher suite")
	}
	key, iv = s.trafficKey(secret)
	return key, iv, nil
}
