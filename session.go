package wiredin

import (
	"crypto/tls"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// sessionCache carries sessions between a standard ClientSessionCache and the mirror.
type sessionCache struct{ std tls.ClientSessionCache }

func (s sessionCache) Get(key string) (*gotls.ClientSessionState, bool) {
	cs, ok := s.std.Get(key)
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
	gs, err := gotls.ParseSessionState(b)
	if err != nil {
		return nil, false
	}
	out, err := gotls.NewResumptionState(ticket, gs)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (s sessionCache) Put(key string, cs *gotls.ClientSessionState) {
	if cs == nil {
		s.std.Put(key, nil)
		return
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil {
		return
	}
	b, err := state.Bytes()
	if err != nil {
		return
	}
	ss, err := tls.ParseSessionState(b)
	if err != nil {
		return
	}
	out, err := tls.NewResumptionState(ticket, ss)
	if err != nil {
		return
	}
	s.std.Put(key, out)
}

// discardCache lets the mirror accept tickets it was offered without storing them.
type discardCache struct{}

func (discardCache) Get(string) (*gotls.ClientSessionState, bool) { return nil, false }
func (discardCache) Put(string, *gotls.ClientSessionState)        {}

func bridgeCache(std tls.ClientSessionCache, spec *ClientHelloSpec) gotls.ClientSessionCache {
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
	if std != nil && (psk || (ticket && max < tls.VersionTLS13)) {
		return sessionCache{std}
	}
	if ticket || psk {
		return discardCache{}
	}
	return nil
}
