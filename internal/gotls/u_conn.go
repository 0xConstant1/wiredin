package tls

import (
	"net"
	"slices"
)

type uState struct {
	spec *ClientHelloSpec
	keys map[CurveID]*keySharePrivateKeys
}

// UClient is Client with the ClientHello rendered from spec.
func UClient(conn net.Conn, config *Config, spec *ClientHelloSpec) *Conn {
	c := Client(conn, config)
	c.u = &uState{spec: spec}
	return c
}

func (c *Conn) uApply(hello *clientHelloMsg, keys **keySharePrivateKeys) error {
	if c.u == nil {
		return nil
	}
	s := c.u.spec
	if err := s.Validate(); err != nil {
		return err
	}
	hello.ocspStapling = false
	hello.supportedCurves = nil
	hello.supportedPoints = nil
	hello.ticketSupported = false
	hello.supportedSignatureAlgorithms = nil
	hello.supportedSignatureAlgorithmsCert = nil
	hello.secureRenegotiationSupported = false
	hello.extendedMasterSecret = false
	hello.alpnProtocols = nil
	hello.scts = false
	hello.supportedVersions = nil
	hello.pskModes = nil
	hello.keyShares = nil
	hello.cipherSuites = slices.Clone(s.CipherSuites)
	hello.compressionMethods = []uint8{compressionNone}
	if s.CompressionMethods != nil {
		hello.compressionMethods = slices.Clone(s.CompressionMethods)
	}
	hasSNI := false
	var shares *KeyShareExtension
	for _, e := range s.Extensions {
		switch e := e.(type) {
		case *SNIExtension:
			hasSNI = true
		case *KeyShareExtension:
			shares = e
		}
		if w, ok := e.(wiredExtension); ok {
			if err := w.apply(hello); err != nil {
				return err
			}
		}
	}
	if !hasSNI {
		hello.serverName = ""
	}
	*keys = nil
	if shares != nil {
		if err := c.uKeyShares(hello, shares, keys); err != nil {
			return err
		}
	}
	hello.u = c.u
	return nil
}

func (c *Conn) uKeyShares(hello *clientHelloMsg, e *KeyShareExtension, keys **keySharePrivateKeys) error {
	for _, g := range curveIDs(e.Groups) {
		ke, err := keyExchangeForCurveID(g)
		if err != nil {
			return err
		}
		k, shares, err := ke.keyShares(c.config.rand())
		if err != nil {
			return err
		}
		hello.keyShares = append(hello.keyShares, shares[0])
		if *keys == nil {
			*keys = k
		}
	}
	return nil
}
