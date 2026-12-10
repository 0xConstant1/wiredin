package wiredin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// sessionCache carries sessions between a standard ClientSessionCache and the mirror.
type sessionCache struct {
	std    tls.ClientSessionCache
	suffix string // the port, for per host:port stacks
	ems    bool   // the hello offers extended_master_secret
}

func (s sessionCache) Get(key string) (*gotls.ClientSessionState, bool) {
	cs, ok := s.std.Get(key + s.suffix)
	if !ok || cs == nil {
		return nil, false
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil {
		return nil, false
	}
	b, err := state.Bytes()
	if err != nil {
		return nil, false
	}
	for _, e := range state.Extra {
		if bytes.HasPrefix(e, []byte(lenientSessionTag)) {
			b = e[len(lenientSessionTag):]
		}
	}
	gs, err := gotls.ParseSessionState(b)
	if err != nil || !gs.UResumableBy(s.ems) {
		return nil, false
	}
	if i := slices.IndexFunc(gs.Extra, isCertlessTag); i >= 0 {
		gs = gs.UWithoutPeerChain(slices.Delete(slices.Clone(gs.Extra), i, i+1))
	}
	out, err := gotls.NewResumptionState(ticket, gs)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (s sessionCache) Put(key string, cs *gotls.ClientSessionState) {
	if cs == nil {
		s.std.Put(key+s.suffix, nil)
		return
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil {
		return
	}
	if !state.UHasPeerChain() {
		if out, err := certlessStandIn(ticket, state); err == nil {
			s.std.Put(key+s.suffix, out)
		}
		return
	}
	b, err := state.Bytes()
	if err != nil {
		return
	}
	ss, err := tls.ParseSessionState(b)
	if err != nil {
		if ss, err = lenientStandIn(state, b); err != nil {
			return
		}
	}
	out, err := tls.NewResumptionState(ticket, ss)
	if err != nil {
		return
	}
	s.std.Put(key+s.suffix, out)
}

// lenientSessionTag starts an Extra entry holding a whole mirror session
// whose certificates crypto/tls cannot parse.
const lenientSessionTag = "wiredin-lenient-v1"

var placeholder = sync.OnceValues(func() (*x509.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wiredin lenient session placeholder"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
})

// lenientStandIn is a crypto/tls session for a mirror session whose
// certificates crypto/tls rejects: a placeholder chain, and the mirror
// session's bytes in Extra.
func lenientStandIn(state *gotls.SessionState, b []byte) (*tls.SessionState, error) {
	cert, err := placeholder()
	if err != nil {
		return nil, err
	}
	sb, err := state.UWithPeerChain([]*x509.Certificate{cert}, append([]byte(lenientSessionTag), b...)).Bytes()
	if err != nil {
		return nil, err
	}
	return tls.ParseSessionState(sb)
}

// certlessSessionTag is the Extra entry of a crypto/tls session standing in
// for a mirror session with no certificates, which crypto/tls cannot hold:
// one made from its parts, or one resumed from such a session.
const certlessSessionTag = "wiredin-certless-v1"

func isCertlessTag(e []byte) bool { return string(e) == certlessSessionTag }

// certlessStandIn is a crypto/tls session for state, which has no
// certificates: a placeholder chain, dropped again when the mirror loads it.
func certlessStandIn(ticket []byte, state *gotls.SessionState) (*tls.ClientSessionState, error) {
	cert, err := placeholder()
	if err != nil {
		return nil, err
	}
	b, err := state.UWithPeerChain([]*x509.Certificate{cert}, []byte(certlessSessionTag)).Bytes()
	if err != nil {
		return nil, err
	}
	ss, err := tls.ParseSessionState(b)
	if err != nil {
		return nil, err
	}
	return tls.NewResumptionState(ticket, ss)
}

// discardCache lets the mirror accept tickets it was offered without storing them.
type discardCache struct{}

func (discardCache) Get(string) (*gotls.ClientSessionState, bool) { return nil, false }
func (discardCache) Put(string, *gotls.ClientSessionState)        {}

func bridgeCache(std tls.ClientSessionCache, spec *ClientHelloSpec, policy ResumePolicy, remote net.Addr) gotls.ClientSessionCache {
	var psk, ticket bool
	for _, e := range spec.Extensions {
		switch e.(type) {
		case *PreSharedKeyExtension:
			psk = true
		case *SessionTicketExtension:
			ticket = true
		}
	}
	_, max := gotls.SpecVersions(spec)
	if std != nil && policy != ResumeNever && (psk || (ticket && max < tls.VersionTLS13)) {
		sc := sessionCache{std: std, ems: hasExtension[*ExtendedMasterSecretExtension](spec)}
		if policy == ResumePerHostPort && remote != nil {
			if _, port, err := net.SplitHostPort(remote.String()); err == nil {
				sc.suffix = ":" + port
			} else {
				sc.suffix = "|" + remote.String()
			}
		}
		return sc
	}
	if ticket || psk {
		return discardCache{}
	}
	return nil
}
