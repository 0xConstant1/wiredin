package tls

import (
	"crypto/x509"
	"errors"
)

// uVerifyAllLater reports whether every certificate check waits for the end
// of the handshake (LateVerifyAll).
func (c *Conn) uVerifyAllLater() bool { return c.u != nil && c.u.stack.LateVerify == LateVerifyAll }

// uHandshakeDNSName is the name the chain is verified for in the handshake:
// none when LateVerifyName checks it later.
func (c *Conn) uHandshakeDNSName() string {
	if c.u != nil && c.u.stack.LateVerify == LateVerifyName {
		return ""
	}
	return c.config.ServerName
}

// uVerifyLate runs the checks the stack's LateVerify held back.
func (c *Conn) uVerifyLate() error {
	if c.u == nil || c.config.EncryptedClientHelloConfigList != nil && !c.echAccepted {
		return nil
	}
	switch c.u.stack.LateVerify {
	case LateVerifyAll:
		return c.uVerifyAllLate()
	case LateVerifyName:
		return c.uVerifyNameLate()
	}
	return nil
}

// uVerifyAllLate runs what LateVerifyAll held back where Go would have run
// it: the chain and VerifyPeerCertificate in a first full handshake, and
// VerifyConnection in it or in a resumption. A failure sends no alert.
func (c *Conn) uVerifyAllLate() error {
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

// uVerifyNameLate checks the server's name on the first handshake, full or
// resumed, as OkHttp's hostname verifier does on each new connection. A
// failure closes the connection as Close does.
func (c *Conn) uVerifyNameLate() error {
	if c.handshakes > 0 || c.config.InsecureSkipVerify || c.config.ServerName == "" {
		return nil
	}
	err := c.peerCertificates[0].VerifyHostname(c.config.ServerName)
	if err == nil {
		return nil
	}
	if c.uCloseNotify() {
		c.uSendClose()
	}
	return &CertificateVerificationError{UnverifiedCertificates: c.peerCertificates, Err: err}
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
