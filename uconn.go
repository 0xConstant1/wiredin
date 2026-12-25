package wiredin

import (
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// Profile is a client stack to pass for.
type Profile struct {
	Name string
	// Version is the browser version the profile matches, if it has one.
	Version string
	Spec    func() *ClientHelloSpec // called once per connection
	Stack   Stack
	// HTTP is how the client speaks HTTP over the connection; package httpc reads it and
	// UClient ignores it. The zero HTTPStack is HTTP/1.1 only, in the caller's order, with a
	// fresh connection per request.
	HTTP HTTPStack
}

// UConn is a TLS client connection whose ClientHello follows a Profile.
type UConn struct {
	conn      *gotls.Conn
	handedOff atomic.Bool
}

// UClient returns a client over conn that hellos like p.
//
// The profile decides cipher suites, groups, ALPN and versions: config's CipherSuites,
// CurvePreferences, NextProtos, MinVersion and MaxVersion are ignored. WithALPN
// changes the ALPN protocols.
func UClient(conn net.Conn, config *tls.Config, p Profile, opts ...Option) (*UConn, error) {
	if config == nil {
		config = &tls.Config{}
	}
	spec, err := profileSpec(config, p)
	if err != nil {
		return nil, err
	}
	var remote net.Addr
	if conn != nil {
		remote = conn.RemoteAddr()
	}
	g, o, err := mirrorConfig(config, spec, p.Stack, remote, opts)
	if err != nil {
		return nil, err
	}
	c := gotls.UClientWithStack(conn, g, spec, p.Stack)
	if f := o.frag; f != nil {
		c.USetFragmentation(f.RecordSize, f.SegmentSize, f.Delay)
	}
	if f := o.sessionID; f != nil {
		c.USetSessionID(func(random, raw []byte, ecdhFn func(*ecdh.PublicKey) ([]byte, error)) ([]byte, error) {
			return f(HelloInfo{Random: random, Raw: raw, ecdh: ecdhFn})
		})
	}
	if o.random != nil {
		c.USetClientRandom(o.random)
	}
	if len(o.schemes) > 0 {
		c.USetServerSchemes(fromStdSchemes(o.schemes))
	}
	return &UConn{conn: c}, nil
}

// HandshakeHellos returns the ClientHello and ServerHello messages of the
// handshake that is running, for Config.VerifyPeerCertificate and
// VerifyConnection; after a HelloRetryRequest they are the second
// ClientHello and the ServerHello. Outside a handshake both are nil.
func (c *UConn) HandshakeHellos() (clientHello, serverHello []byte) {
	return c.conn.UHandshakeHellos()
}

func profileSpec(config *tls.Config, p Profile) (*ClientHelloSpec, error) {
	if p.Spec == nil {
		return nil, errors.New("wiredin: profile has no Spec")
	}
	spec := p.Spec()
	if spec == nil {
		return nil, errors.New("wiredin: profile Spec returned nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if config.EncryptedClientHelloConfigList != nil && !hasExtension[*GREASEECHExtension](spec) {
		return nil, errors.New("wiredin: EncryptedClientHelloConfigList needs a GREASEECHExtension in the spec")
	}
	return spec, nil
}

func hasExtension[T Extension](spec *ClientHelloSpec) bool {
	return slices.ContainsFunc(spec.Extensions, func(e Extension) bool {
		_, ok := e.(T)
		return ok
	})
}

func mirrorConfig(config *tls.Config, spec *ClientHelloSpec, stack Stack, remote net.Addr, opts []Option) (*gotls.Config, options, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if err := o.setALPN(spec); err != nil {
		return nil, o, err
	}
	if stack.TLS13Padding < 0 || stack.TLS13Padding > 255 {
		return nil, o, fmt.Errorf("wiredin: Stack.TLS13Padding %d is outside 0 to 255", stack.TLS13Padding)
	}
	g, err := convertConfig(config, spec, stack, remote)
	if err != nil {
		return nil, o, err
	}
	if err := o.apply(config, spec, g); err != nil {
		return nil, o, err
	}
	return g, o, nil
}

func (c *UConn) Handshake() error { return convertError(c.conn.Handshake()) }

func (c *UConn) HandshakeContext(ctx context.Context) error {
	return convertError(c.conn.HandshakeContext(ctx))
}

func (c *UConn) Read(b []byte) (int, error) {
	n, err := c.conn.Read(b)
	return n, convertError(err)
}

func (c *UConn) Write(b []byte) (int, error) {
	n, err := c.conn.Write(b)
	return n, convertError(err)
}

func (c *UConn) Close() error {
	if c.handedOff.Load() {
		return ErrHandedOff
	}
	return convertError(c.conn.Close())
}
func (c *UConn) CloseWrite() error {
	if c.handedOff.Load() {
		return ErrHandedOff
	}
	return convertError(c.conn.CloseWrite())
}
func (c *UConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *UConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *UConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *UConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *UConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
func (c *UConn) NetConn() net.Conn                  { return c.conn.NetConn() }
func (c *UConn) OCSPResponse() []byte               { return c.conn.OCSPResponse() }

// PeerApplicationSettings returns the server's ALPS settings, nil if it sent
// none.
func (c *UConn) PeerApplicationSettings() []byte {
	if c.conn == nil {
		return nil
	}
	return c.conn.PeerApplicationSettings()
}
func (c *UConn) VerifyHostname(host string) error { return c.conn.VerifyHostname(host) }

// ConnectionState returns the connection's state. PeerCertificates[0].PublicKey can hold a
// type crypto/x509 does not export for RSA-PSS and brainpool leaves.
func (c *UConn) ConnectionState() tls.ConnectionState {
	return convertState(c.conn.ConnectionState())
}

func (c *UConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	st := c.conn.ConnectionState()
	return st.ExportKeyingMaterial(label, context, length)
}
