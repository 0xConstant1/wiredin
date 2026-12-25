package tls

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
)

type uState struct {
	spec  *ClientHelloSpec
	keys  map[CurveID]*keySharePrivateKeys
	stack Stack
	pha   *uPHA
	reneg *uRenegSession
	alps  []byte // the server's ALPS settings, nil if it sent none
	// record_size_limit: ours and the server's, both 0 unless negotiated
	recordLimit, peerRecordLimit uint16
	dc                           *uDelegatedCredential // the server's, TLS 1.3
	frag                         uFragmentation
	base                         *ClientHelloSpec // the spec as given, before renegotiation and GREASE
	protocol                     string           // the first handshake's ALPN protocol
	ech                          bool             // the hello is split into inner and outer
	renegHello                   bool             // a renegotiation hello awaits its ServerHello
	renegData                    []byte           // application data kept across a renegotiation
	renegAbort                   bool             // abandon the renegotiation once the server answers
	peerClosed                   atomic.Bool      // the server sent close_notify
	lateSecret                   []byte           // the client handshake secret, held for the second flight
	falseStart                   uFalseStart
	nagle                        bool // Stack.Nagle is in effect on the socket
	sessionID                    USessionIDFunc
	clientHello, serverHello     []byte // the handshake's, while it runs
	serverSchemes                []SignatureScheme
	first                        uFirstHandshake
	random                       []byte // the first handshake's client random, if the caller chose it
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
	if c.u.base == nil {
		c.u.base = c.u.spec
		if s := c.u.spec; s.ShuffleExtensions {
			shuffled := *s
			shuffled.Extensions = ShuffleChromeExtensions(s.Extensions)
			c.u.base = &shuffled
		}
	}
	spec := c.u.base
	if err := spec.Validate(); err != nil {
		return err
	}
	// A renegotiation hello is TLS 1.2 only; NSS's carries no key shares.
	if c.handshakes > 0 && c.u.stack.Renegotiation != RenegGo {
		spec = uRenegotiationSpec(spec, c.u.stack.Renegotiation)
	}
	// Every handshake draws its own GREASE values, as BoringSSL does.
	if uSpecHasGREASE(spec) {
		g, err := uDrawGrease(c.config.rand())
		if err != nil {
			return err
		}
		spec = uGreaseSpec(spec, g)
	}
	c.u.spec = spec
	s := c.u.spec
	if s.NoSessionID {
		hello.sessionId = nil
	}
	if c.u.random != nil && c.handshakes == 0 {
		copy(hello.random, c.u.random)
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
		case *GREASEECHExtension:
			if c.config.EncryptedClientHelloConfigList != nil {
				break // makeClientHello replaces it with the real extension
			}
			ech, err := uGreaseECH(e, c.config.rand())
			if err != nil {
				return err
			}
			hello.encryptedClientHello = ech
		}
		if w, ok := e.(wiredExtension); ok {
			if err := w.apply(hello); err != nil {
				return err
			}
		}
	}
	if !hasSNI || (c.u.stack.SNI == SNIRequiresDot && !strings.Contains(hello.serverName, ".")) {
		hello.serverName = ""
	}
	*keys = nil
	if shares != nil {
		if err := c.uKeyShares(hello, shares, keys); err != nil {
			return err
		}
	}
	c.u.ech = c.config.EncryptedClientHelloConfigList != nil
	if c.u.ech {
		// Only TLS 1.3 sessions can resume under ECH; the rest live outside it.
		hello.supportedVersions = slices.DeleteFunc(hello.supportedVersions, func(v uint16) bool { return v < VersionTLS13 })
	}
	hello.u = c.u
	return nil
}

func (c *Conn) uKeyShares(hello *clientHelloMsg, e *KeyShareExtension, keys **keySharePrivateKeys) error {
	c.u.keys = map[CurveID]*keySharePrivateKeys{}
	fallbacks := map[CurveID]keyShare{}
	fallbackOf := map[CurveID]CurveID{}
	for _, g := range curveIDs(e.Groups) {
		if isGREASEValue(uint16(g)) {
			hello.keyShares = append(hello.keyShares, keyShare{group: g, data: []byte{0}})
			continue
		}
		if ks, ok := fallbacks[g]; ok {
			hello.keyShares = append(hello.keyShares, ks)
			c.u.keys[g] = c.u.keys[fallbackOf[g]]
			continue
		}
		ke, err := keyExchangeForCurveID(g)
		if err != nil {
			return fmt.Errorf("tls: spec shares group %v, which is not supported", g)
		}
		k, shares, err := ke.keyShares(c.config.rand())
		if err != nil {
			return err
		}
		hello.keyShares = append(hello.keyShares, shares[0])
		c.u.keys[g] = k
		if !e.ReuseX25519 {
			continue
		}
		for _, s := range shares[1:] {
			fallbacks[s.group] = s
			fallbackOf[s.group] = g
		}
	}
	for _, g := range e.Groups {
		if k := c.u.keys[CurveID(g)]; k != nil {
			*keys = k
			break
		}
	}
	return nil
}

// uKeyShareKeys returns the private keys of the share the server picked, or
// fallback if the hello did not send that share, and drops the rest.
func (c *Conn) uKeyShareKeys(group CurveID, fallback *keySharePrivateKeys) *keySharePrivateKeys {
	if c.u == nil {
		return fallback
	}
	k := c.u.keys[group]
	c.uDropKeyShares()
	if k == nil {
		return fallback
	}
	return k
}

// uDropKeyShares lets the key shares' private keys go once the server has
// answered, so that an idle connection holds no ML-KEM key.
func (c *Conn) uDropKeyShares() {
	if c.u != nil {
		c.u.keys = nil
	}
}

// uTestGoKeyShares, when set, is called whenever Go's own key share is made.
var uTestGoKeyShares func()

// uGoKeyShares is ke.keyShares for a Conn without a spec; a spec's key shares
// are made in uApply.
func (c *Conn) uGoKeyShares(ke keyExchange, rand io.Reader) (*keySharePrivateKeys, []keyShare, error) {
	if c.u != nil {
		return nil, nil, nil
	}
	if uTestGoKeyShares != nil {
		uTestGoKeyShares()
	}
	return ke.keyShares(rand)
}
