package httpc

import (
	"net"
	"sync"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// corkConn is the socket under a TLS connection. While corked it keeps what TLS writes and
// sends it in one write when uncorked, so several records leave together.
type corkConn struct {
	net.Conn

	mu     sync.Mutex
	corked bool
	buf    []byte
}

func (c *corkConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.corked {
		c.buf = append(c.buf, b...)
		c.mu.Unlock()
		return len(b), nil
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *corkConn) cork() {
	c.mu.Lock()
	c.corked = true
	c.mu.Unlock()
}

// uncork sends what was kept, in one write.
func (c *corkConn) uncork() error {
	c.mu.Lock()
	b := c.buf
	c.buf, c.corked = nil, false
	c.mu.Unlock()
	if len(b) == 0 {
		return nil
	}
	_, err := c.Conn.Write(b)
	return err
}

// SetNoDelay turns Nagle's algorithm off or on, as the TLS layer does for the profiles that
// leave it on (Stack.Nagle). A socket that is not TCP is left alone.
func (c *corkConn) SetNoDelay(noDelay bool) error {
	if tc, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return tc.SetNoDelay(noDelay)
	}
	return nil
}

// tlsConn is a profile's TLS connection over a corkConn, so HTTP can group its records
// into socket writes as the profile's client does.
type tlsConn struct {
	*wiredin.UConn
	raw *corkConn
}

var (
	_ wire.RecordWriter = (*tlsConn)(nil)
	_ wire.SocketCloser = (*tlsConn)(nil)
)

// SetLinger has the close of the socket reset the connection (0), as net.TCPConn's does.
func (c *tlsConn) SetLinger(sec int) error {
	if tc, ok := c.raw.Conn.(interface{ SetLinger(int) error }); ok {
		return tc.SetLinger(sec)
	}
	return nil
}

func (c *tlsConn) CloseSocket() { c.raw.Conn.Close() }

func (c *tlsConn) WriteRecords(records ...[]byte) error {
	c.raw.cork()
	for _, r := range records {
		if _, err := c.UConn.Write(r); err != nil {
			c.raw.uncork()
			return err
		}
	}
	return c.raw.uncork()
}

// setKeepAlive sets the TCP keep-alive of the socket under nc as a dialer's KeepAlive does,
// with 0 for none. A socket that is not TCP, such as a caller's dialer may return, is left
// alone.
func setKeepAlive(nc net.Conn, d time.Duration) {
	if tc, ok := nc.(*tlsConn); ok {
		nc = tc.raw.Conn
	}
	ka, ok := nc.(interface {
		SetKeepAliveConfig(net.KeepAliveConfig) error
	})
	if !ok {
		return
	}
	_ = ka.SetKeepAliveConfig(net.KeepAliveConfig{Enable: d > 0, Idle: d, Interval: d})
}
