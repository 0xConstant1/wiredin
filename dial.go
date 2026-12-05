package wiredin

import (
	"context"
	"crypto/tls"
	"net"
)

func Dial(network, addr string, config *tls.Config, p Profile, opts ...Option) (*UConn, error) {
	return DialContext(context.Background(), network, addr, config, p, opts...)
}

// DialContext sets ServerName from addr's host when empty, handshakes, and closes the conn on failure.
func DialContext(ctx context.Context, network, addr string, config *tls.Config, p Profile, opts ...Option) (*UConn, error) {
	config, err := dialConfig(config, addr)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	nc, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return handshake(ctx, nc, config, p, opts...)
}

// dialConfig returns config with ServerName set from addr's host when empty.
func dialConfig(config *tls.Config, addr string) (*tls.Config, error) {
	if config == nil {
		config = &tls.Config{}
	}
	if config.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		config = config.Clone()
		config.ServerName = host
	}
	return config, nil
}

func handshake(ctx context.Context, nc net.Conn, config *tls.Config, p Profile, opts ...Option) (*UConn, error) {
	c, err := UClient(nc, config, p, opts...)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if err := c.HandshakeContext(ctx); err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}
