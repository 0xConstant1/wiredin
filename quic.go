package wiredin

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// QUICConn is the client side of a QUIC TLS handshake whose ClientHello
// follows a Profile. It is used like tls.QUICConn.
type QUICConn struct {
	conn        *gotls.QUICConn
	stored      map[*tls.SessionState]*gotls.SessionState
	storedOrder []*tls.SessionState
	// The last resume event's state, whose EarlyData the caller may clear.
	resume       *tls.SessionState
	resumeMirror *gotls.SessionState
}

// QUICClient returns a QUIC client that hellos like p. The profile must offer
// TLS 1.3 only and carry a QUICTransportParametersExtension.
func QUICClient(config *tls.QUICConfig, p Profile, opts ...Option) (*QUICConn, error) {
	cfg := config.TLSConfig
	if cfg == nil {
		cfg = &tls.Config{}
	}
	spec, err := profileSpec(cfg, p)
	if err != nil {
		return nil, err
	}
	if hasExtension[*RecordSizeLimitExtension](spec) {
		return nil, errors.New("wiredin: QUIC does not use record_size_limit (RFC 9001 section 8.4)")
	}
	if !hasExtension[*QUICTransportParametersExtension](spec) {
		return nil, errors.New("wiredin: a QUIC profile needs a QUICTransportParametersExtension")
	}
	if min, max := gotls.SpecVersions(spec); min != tls.VersionTLS13 || max != tls.VersionTLS13 {
		return nil, errors.New("wiredin: a QUIC profile must offer TLS 1.3 only")
	}
	g, o, err := mirrorConfig(cfg, spec, p.Stack, nil, opts)
	if err != nil {
		return nil, err
	}
	if o.frag != nil {
		return nil, errors.New("wiredin: QUIC does not take WithFragmentation")
	}
	if o.sessionID != nil {
		return nil, errors.New("wiredin: QUIC hellos have no session ID")
	}
	if o.random != nil {
		return nil, errors.New("wiredin: QUIC does not take WithClientRandom")
	}
	if o.schemes != nil {
		return nil, errors.New("wiredin: QUIC does not take WithServerSchemes")
	}
	q := gotls.UQUICClient(&gotls.QUICConfig{TLSConfig: g, EnableSessionEvents: config.EnableSessionEvents}, spec, p.Stack)
	return &QUICConn{conn: q, stored: map[*tls.SessionState]*gotls.SessionState{}}, nil
}

// sync hands the mirror what the caller changed on the last resume event.
func (q *QUICConn) sync() {
	if q.resume != nil {
		q.resumeMirror.EarlyData = q.resume.EarlyData
		q.resume, q.resumeMirror = nil, nil
	}
}

func (q *QUICConn) Start(ctx context.Context) error { return convertError(q.conn.Start(ctx)) }

func (q *QUICConn) NextEvent() tls.QUICEvent {
	q.sync()
	e := q.conn.NextEvent()
	out := tls.QUICEvent{
		Kind:  tls.QUICEventKind(e.Kind),
		Level: tls.QUICEncryptionLevel(e.Level),
		Data:  e.Data,
		Suite: e.Suite,
		Err:   convertError(e.Err),
	}
	if e.SessionState != nil {
		s, err := stdSession(e.SessionState)
		if err != nil {
			return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: err}
		}
		out.SessionState = s
		switch e.Kind {
		case gotls.QUICStoreSession:
			q.store(s, e.SessionState)
		case gotls.QUICResumeSession:
			q.resume, q.resumeMirror = s, e.SessionState
		}
	}
	return out
}

func stdSession(s *gotls.SessionState) (*tls.SessionState, error) {
	b, err := s.Bytes()
	if err != nil {
		return nil, err
	}
	return tls.ParseSessionState(b)
}

func (q *QUICConn) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	q.sync()
	return convertError(q.conn.HandleData(gotls.QUICEncryptionLevel(level), data))
}

func (q *QUICConn) SetTransportParameters(params []byte) { q.conn.SetTransportParameters(params) }

// StoreSession stores a session from a QUICStoreSession event; the ticket
// is not in SessionState.Bytes, so other states are refused.
func (q *QUICConn) StoreSession(s *tls.SessionState) error {
	g, ok := q.stored[s]
	if !ok {
		return errors.New("wiredin: StoreSession needs a SessionState from a QUICStoreSession event")
	}
	delete(q.stored, s)
	q.storedOrder = slices.DeleteFunc(q.storedOrder, func(x *tls.SessionState) bool { return x == s })
	g.EarlyData = s.EarlyData
	return convertError(q.conn.StoreSession(g))
}

func (q *QUICConn) ConnectionState() tls.ConnectionState {
	return convertState(q.conn.ConnectionState())
}

func (q *QUICConn) Close() error {
	clear(q.stored)
	return convertError(q.conn.Close())
}

// quicMaxStored bounds the store events a QUICConn keeps for StoreSession.
const quicMaxStored = 4

// store keeps the mirror state behind a store event's session, dropping the
// oldest beyond quicMaxStored: servers send few tickets, and callers store
// them as the events come.
func (q *QUICConn) store(s *tls.SessionState, g *gotls.SessionState) {
	if len(q.storedOrder) == quicMaxStored {
		delete(q.stored, q.storedOrder[0])
		q.storedOrder = q.storedOrder[1:]
	}
	q.stored[s] = g
	q.storedOrder = append(q.storedOrder, s)
}
