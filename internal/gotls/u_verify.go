package tls

import (
	"crypto/x509"
	"errors"
)

// uVerifyLater reports whether the server's certificate checks wait for the
// end of the handshake (Stack.VerifyAfterHandshake).
func (c *Conn) uVerifyLater() bool { return c.u != nil && c.u.stack.VerifyAfterHandshake }

// uVerifyLate runs the checks uVerifyLater held back, where Go would have run
// them: the chain and VerifyPeerCertificate in a first full handshake, and
// VerifyConnection in it or in a resumption. A failure sends no alert.
func (c *Conn) uVerifyLate() error {
	if !c.uVerifyLater() || c.config.EncryptedClientHelloConfigList != nil && !c.echAccepted {
		return nil
	}
	full := c.handshakes == 0 && !c.didResume
	if full && !c.config.InsecureSkipVerify {
		opts := x509.VerifyOptions{
			Roots:         c.config.RootCAs,
			CurrentTime:   c.config.time(),
			DNSName:       c.config.ServerName,
			Intermediates: x509.NewCertPool(),
		}
		for _, cert := range c.peerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
		chains, err := c.peerCertificates[0].Verify(opts)
		if err == nil {
			c.verifiedChains, err = fipsAllowedChains(chains)
		}
		if err != nil {
			return &CertificateVerificationError{UnverifiedCertificates: c.peerCertificates, Err: err}
		}
	}
	if full && c.config.VerifyPeerCertificate != nil {
		raw := make([][]byte, len(c.peerCertificates))
		for i, cert := range c.peerCertificates {
			raw[i] = cert.Raw
		}
		if err := c.config.VerifyPeerCertificate(raw, c.verifiedChains); err != nil {
			return err
		}
	}
	if (c.handshakes == 0 || c.didResume) && c.config.VerifyConnection != nil {
		return c.config.VerifyConnection(c.connectionStateLocked())
	}
	return nil
}

// uCertificateAlert is the alert for err, leaf's failed verification with opts.
func (c *Conn) uCertificateAlert(leaf *x509.Certificate, opts x509.VerifyOptions, err error) alert {
	if c.u == nil || len(c.u.stack.Alerts) == 0 {
		return alertBadCertificate
	}
	return c.u.alert(uCertificateFailure(leaf, opts, err), alertBadCertificate)
}

// uCertificateFailure classifies a failed verification as OpenSSL does: trust,
// then the name, then expiry. Go checks the leaf's dates and name before its
// chain, so it verifies again without them to see whether the chain is
// trusted. It returns 0 for the failures no stack maps.
func uCertificateFailure(leaf *x509.Certificate, opts x509.VerifyOptions, err error) FailureKind {
	var unknownCA x509.UnknownAuthorityError
	if errors.As(err, &unknownCA) {
		return FailureUnknownCA
	}
	var invalid x509.CertificateInvalidError
	var badName x509.HostnameError
	expired := errors.As(err, &invalid) && invalid.Reason == x509.Expired && invalid.Cert != nil &&
		opts.CurrentTime.After(invalid.Cert.NotAfter)
	if !expired && !errors.As(err, &badName) {
		return 0
	}
	name := opts.DNSName
	opts.DNSName = ""
	if expired {
		opts.CurrentTime = invalid.Cert.NotAfter
	}
	if _, err := leaf.Verify(opts); errors.As(err, &unknownCA) {
		return FailureUnknownCA
	}
	if !expired || name != "" && leaf.VerifyHostname(name) != nil {
		return 0
	}
	return FailureCertificateExpired
}
