package wiredin

import (
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

// SessionParams are the parts of a session a client resumes with.
type SessionParams struct {
	Ticket          []byte // the TLS 1.2 session ticket or the TLS 1.3 PSK identity
	Version         uint16 // VersionTLS12 or VersionTLS13
	CipherSuite     uint16 // a suite of Version
	Secret          []byte // the TLS 1.2 master secret or the TLS 1.3 PSK
	ExtMasterSecret bool   // TLS 1.2: the session used extended_master_secret
	CreatedAt       time.Time
	UseBy           time.Time // TLS 1.3: when the ticket expires; zero is a week after CreatedAt
	AgeAdd          uint32    // TLS 1.3: the ticket_age_add the server chose
}

// NewSession returns a session made from p, for WithSession or a
// ClientSessionCache: one a client shares with a server out of band rather
// than one a handshake made. It holds no server certificates, so resuming it
// checks none; it is as trustworthy as the way Secret was shared. Tickets the
// server sends on the resumed connection resume in turn. A zero CreatedAt is
// now.
func NewSession(p SessionParams) (*tls.ClientSessionState, error) {
	if len(p.Ticket) == 0 || len(p.Secret) == 0 {
		return nil, errors.New("wiredin: a session needs a Ticket and a Secret")
	}
	if p.Version != tls.VersionTLS12 && p.Version != tls.VersionTLS13 {
		return nil, fmt.Errorf("wiredin: sessions of version %#04x cannot be resumed", p.Version)
	}
	if !suiteOfVersion(p.CipherSuite, p.Version) {
		return nil, fmt.Errorf("wiredin: cipher suite %#04x is not one of version %#04x", p.CipherSuite, p.Version)
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	var useBy uint64
	if p.Version == tls.VersionTLS13 {
		if p.UseBy.IsZero() {
			p.UseBy = p.CreatedAt.Add(7 * 24 * time.Hour)
		}
		useBy = uint64(p.UseBy.Unix())
	}
	gs := gotls.UNewSessionState(true, p.Version, p.CipherSuite, p.Secret, p.ExtMasterSecret, uint64(p.CreatedAt.Unix()), useBy, p.AgeAdd)
	return certlessStandIn(p.Ticket, gs)
}

func suiteOfVersion(id, version uint16) bool {
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if s.ID == id {
			return slices.Contains(s.SupportedVersions, version)
		}
	}
	return false
}
