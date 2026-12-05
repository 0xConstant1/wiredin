package wiredin

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

type options struct {
	verifyName string
	skipTime   bool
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

func (o *options) apply(config *tls.Config, g *gotls.Config) error {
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
