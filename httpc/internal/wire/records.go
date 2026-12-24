package wire

import (
	"net"
	"slices"
)

// RecordWriter is a TLS connection that can send several records in one socket write.
type RecordWriter interface {
	// WriteRecords writes each element as TLS records of its own and sends them all in one
	// socket write.
	WriteRecords(records ...[]byte) error
}

// WriteRecords sends records in one socket write, each in TLS records of its own when nc is
// a RecordWriter. Over any other connection, which has no records, it writes them joined.
func WriteRecords(nc net.Conn, records ...[]byte) error {
	if rw, ok := nc.(RecordWriter); ok {
		return rw.WriteRecords(records...)
	}
	_, err := nc.Write(slices.Concat(records...))
	return err
}

// CloseSocket closes the socket under nc with no TLS alert, when nc is a SocketCloser. The
// caller still closes nc.
func CloseSocket(nc net.Conn) {
	if sc, ok := nc.(SocketCloser); ok {
		sc.CloseSocket()
	}
}

// SocketCloser is a TLS connection that can close its socket without a close_notify.
type SocketCloser interface{ CloseSocket() }
