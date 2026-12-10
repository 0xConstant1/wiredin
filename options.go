package wiredin

import (
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

type options struct {
	verifyName string
	skipTime   bool
	frag       *Fragmentation
	sessionID  func(HelloInfo) ([]byte, error)
	schemes    []tls.SignatureScheme
	session    *tls.ClientSessionState
	random     []byte
	alpn       []string
	alpnSet    bool
}

// HelloInfo is the ClientHello a WithSessionID function chooses the session ID for.
type HelloInfo struct {
	Random []byte // the hello's random
	Raw    []byte // the ClientHello message, with its 32-byte session ID zeroed
	ecdh   func(*ecdh.PublicKey) ([]byte, error)
}

// ECDH returns the X25519 shared secret of peer and the hello's key share:
// its X25519 share, or else the X25519 part of its X25519MLKEM768 share. The
// private key stays in the connection; the shared secret it returns is secret.
func (h HelloInfo) ECDH(peer *ecdh.PublicKey) ([]byte, error) { return h.ecdh(peer) }

// WithSessionID has f choose the 32-byte session ID of the first ClientHello
// once the rest of it is rendered. The handshake fails if f does, or when the
// hello offers a session to resume or ECH, whose binders cover the session ID.
// QUICClient rejects it.
func WithSessionID(f func(HelloInfo) ([]byte, error)) Option {
	return func(o *options) { o.sessionID = f }
}

// WithServerSchemes lets the server sign a TLS 1.3 handshake with these
// schemes too, though the hello does not offer them: REALITY's server signs
// with Ed25519, which no browser offers. QUICClient rejects it.
func WithServerSchemes(schemes ...tls.SignatureScheme) Option {
	return func(o *options) { o.schemes = schemes }
}

// WithClientRandom has the ClientHello carry random, which must be 32 bytes,
// in place of one drawn from Config.Rand; a HelloRetryRequest's second hello
// keeps it, a renegotiation draws its own. It cannot be combined with ECH,
// whose outer hello draws its own random. QUICClient rejects it.
func WithClientRandom(random []byte) Option {
	return func(o *options) { o.random = random }
}

// WithSession has the connection offer s, whatever Config.ClientSessionCache
// holds for the server; tickets the server sends still go to the cache. The
// profile's hello must be able to offer a session: a pre_shared_key
// extension, or a session_ticket one below TLS 1.3.
func WithSession(s *tls.ClientSessionState) Option {
	return func(o *options) { o.session = s }
}

// injectedSession answers every lookup with one session.
type injectedSession struct {
	s    *tls.ClientSessionState
	next tls.ClientSessionCache
}

func (c injectedSession) Get(string) (*tls.ClientSessionState, bool) { return c.s, true }
func (c injectedSession) Put(key string, cs *tls.ClientSessionState) {
	if c.next != nil {
		c.next.Put(key, cs)
	}
}

// Fragmentation splits the ClientHello. RecordSize splits the message into
// handshake records of at most that many payload bytes; SegmentSize splits
// each socket write that carries ClientHello bytes into writes of at most
// that many bytes, Delay apart. Zero turns either off. Both hellos of a
// HelloRetryRequest are split; nothing else is.
type Fragmentation struct {
	RecordSize, SegmentSize int
	Delay                   time.Duration
}

// WithFragmentation splits the ClientHello as f says. QUICClient rejects it.
func WithFragmentation(f Fragmentation) Option {
	return func(o *options) { o.frag = &f }
}

// WithALPN offers protos in the hello's ALPN extension in place of the
// profile's, as a browser does for a WebSocket or an HTTP/1.1-only fetch.
// ALPS keeps only the protocols still offered, and goes when none is. With
// no protocols the hello sends neither, as .NET does once an origin has
// refused h2. The profile's hello must offer ALPN.
func WithALPN(protos ...string) Option {
	return func(o *options) { o.alpn, o.alpnSet = slices.Clone(protos), true }
}

// setALPN puts o.alpn in spec, which is the connection's own.
func (o *options) setALPN(spec *ClientHelloSpec) error {
	if !o.alpnSet {
		return nil
	}
	if slices.Contains(o.alpn, "") {
		return errors.New("wiredin: WithALPN needs non-empty protocols")
	}
	if !hasExtension[*ALPNExtension](spec) {
		return errors.New("wiredin: WithALPN needs a hello that offers ALPN")
	}
	exts := make([]Extension, 0, len(spec.Extensions))
	for _, e := range spec.Extensions {
		switch e := e.(type) {
		case *ALPNExtension:
			if len(o.alpn) > 0 {
				exts = append(exts, &ALPNExtension{Protocols: slices.Clone(o.alpn)})
			}
			continue
		case *ApplicationSettingsExtension:
			kept := &ApplicationSettingsExtension{CodePoint: e.CodePoint}
			for _, p := range e.Protocols {
				if slices.Contains(o.alpn, p) {
					kept.Protocols = append(kept.Protocols, p)
				}
			}
			if len(kept.Protocols) == 0 {
				continue
			}
			for p, s := range e.Settings {
				if slices.Contains(kept.Protocols, p) {
					if kept.Settings == nil {
						kept.Settings = map[string][]byte{}
					}
					kept.Settings[p] = s
				}
			}
			exts = append(exts, kept)
			continue
		}
		exts = append(exts, e)
	}
	spec.Extensions = exts
	return nil
}

// Option adjusts a UConn.
type Option func(*options)

// WithServerNameToVerify sends Config.ServerName in SNI but verifies the certificate for name.
//
// With either verification option the chain is checked after Config.VerifyPeerCertificate runs
// (which then sees nil verifiedChains), ConnectionState.VerifiedChains is empty, and a failure is
// the x509 error itself rather than a *tls.CertificateVerificationError. Neither option does
// anything when Config.InsecureSkipVerify is set.
func WithServerNameToVerify(name string) Option {
	return func(o *options) { o.verifyName = name }
}

// WithSkipTimeVerify verifies the chain as of the leaf's NotAfter instead of now.
func WithSkipTimeVerify() Option {
	return func(o *options) { o.skipTime = true }
}

func (o *options) apply(config *tls.Config, spec *ClientHelloSpec, g *gotls.Config) error {
	if f := o.frag; f != nil && (f.RecordSize < 0 || f.SegmentSize < 0 || f.Delay < 0) {
		return errors.New("wiredin: Fragmentation has a negative value")
	}
	if o.sessionID != nil && spec.NoSessionID {
		return errors.New("wiredin: WithSessionID needs a session ID, and the spec sets NoSessionID")
	}
	if o.random != nil {
		if len(o.random) != 32 {
			return fmt.Errorf("wiredin: WithClientRandom needs 32 bytes, not %d", len(o.random))
		}
		if config.EncryptedClientHelloConfigList != nil {
			return errors.New("wiredin: WithClientRandom cannot be combined with ECH")
		}
	}
	if o.session != nil {
		if config.SessionTicketsDisabled {
			return errors.New("wiredin: WithSession with SessionTicketsDisabled")
		}
		_, max := gotls.SpecVersions(spec)
		if !hasExtension[*PreSharedKeyExtension](spec) && (max >= tls.VersionTLS13 || !hasExtension[*SessionTicketExtension](spec)) {
			return errors.New("wiredin: WithSession needs a hello that can offer a session")
		}
		sc, _ := g.ClientSessionCache.(sessionCache)
		sc.std = injectedSession{s: o.session, next: config.ClientSessionCache}
		sc.ems = hasExtension[*ExtendedMasterSecretExtension](spec)
		g.ClientSessionCache = sc
	}
	if o.verifyName == "" && !o.skipTime || config.InsecureSkipVerify {
		return nil
	}
	name := o.verifyName
	if name == "" {
		name = config.ServerName
	}
	if name == "" {
		return errors.New("wiredin: certificate verification options need Config.ServerName or WithServerNameToVerify")
	}
	roots := config.RootCAs
	now := config.Time
	if now == nil {
		now = time.Now
	}
	skipTime := o.skipTime
	next := g.VerifyConnection
	g.InsecureSkipVerify = true
	g.VerifyConnection = func(cs gotls.ConnectionState) error {
		certs := cs.PeerCertificates
		if len(certs) == 0 {
			return errors.New("wiredin: server sent no certificate")
		}
		opts := x509.VerifyOptions{
			Roots:         roots,
			DNSName:       name,
			CurrentTime:   now(),
			Intermediates: x509.NewCertPool(),
		}
		if skipTime {
			opts.CurrentTime = certs[0].NotAfter
		}
		for _, c := range certs[1:] {
			opts.Intermediates.AddCert(c)
		}
		if _, err := certs[0].Verify(opts); err != nil {
			return err
		}
		if next != nil {
			return next(cs)
		}
		return nil
	}
	return nil
}
