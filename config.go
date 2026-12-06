package wiredin

import (
	"crypto/tls"
	"net"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

type fieldClass int

const (
	fieldCopied fieldClass = iota
	fieldConverted
	fieldSpec
	fieldServer
)

var configFields = map[string]fieldClass{
	"Rand":                        fieldCopied,
	"Time":                        fieldCopied,
	"RootCAs":                     fieldCopied,
	"ServerName":                  fieldCopied,
	"InsecureSkipVerify":          fieldCopied,
	"SessionTicketsDisabled":      fieldCopied,
	"DynamicRecordSizingDisabled": fieldCopied,
	"Renegotiation":               fieldCopied,
	"KeyLogWriter":                fieldCopied,
	"VerifyPeerCertificate":       fieldCopied,

	"Certificates":         fieldConverted,
	"GetClientCertificate": fieldConverted,
	"VerifyConnection":     fieldConverted,
	"ClientSessionCache":   fieldConverted,

	"EncryptedClientHelloConfigList":      fieldConverted,
	"EncryptedClientHelloRejectionVerify": fieldConverted,

	"CipherSuites":     fieldSpec,
	"CurvePreferences": fieldSpec,
	"NextProtos":       fieldSpec,
	"MinVersion":       fieldSpec,
	"MaxVersion":       fieldSpec,

	"GetCertificate":              fieldServer,
	"GetConfigForClient":          fieldServer,
	"ClientAuth":                  fieldServer,
	"ClientCAs":                   fieldServer,
	"PreferServerCipherSuites":    fieldServer,
	"SessionTicketKey":            fieldServer,
	"NameToCertificate":           fieldServer,
	"WrapSession":                 fieldServer,
	"UnwrapSession":               fieldServer,
	"EncryptedClientHelloKeys":    fieldServer,
	"GetEncryptedClientHelloKeys": fieldServer,
}

func convertConfig(c *tls.Config, spec *ClientHelloSpec, stack Stack, remote net.Addr) (*gotls.Config, error) {
	if c == nil {
		c = &tls.Config{}
	}
	g := &gotls.Config{
		Rand:                        c.Rand,
		Time:                        c.Time,
		RootCAs:                     c.RootCAs,
		ServerName:                  c.ServerName,
		InsecureSkipVerify:          c.InsecureSkipVerify,
		SessionTicketsDisabled:      c.SessionTicketsDisabled,
		DynamicRecordSizingDisabled: c.DynamicRecordSizingDisabled,
		Renegotiation:               gotls.RenegotiationSupport(c.Renegotiation),
		KeyLogWriter:                c.KeyLogWriter,
		VerifyPeerCertificate:       c.VerifyPeerCertificate,
		// Go makes a share for its first preference before the spec replaces it; keep that one cheap.
		CurvePreferences:   []gotls.CurveID{gotls.X25519},
		NextProtos:         gotls.SpecALPN(spec),
		ClientSessionCache: bridgeCache(c.ClientSessionCache, spec, stack.Resumption, remote),
	}
	g.MinVersion, g.MaxVersion = gotls.SpecVersions(spec)
	if c.EncryptedClientHelloConfigList != nil {
		// The outer hello still offers the spec's versions.
		g.EncryptedClientHelloConfigList = c.EncryptedClientHelloConfigList
		g.MinVersion = max(g.MinVersion, gotls.VersionTLS13)
	}
	if verify := c.EncryptedClientHelloRejectionVerify; verify != nil {
		g.EncryptedClientHelloRejectionVerify = func(cs gotls.ConnectionState) error { return verify(convertState(cs)) }
	}
	for _, cert := range c.Certificates {
		g.Certificates = append(g.Certificates, *toGoCertificate(&cert))
	}
	if get := c.GetClientCertificate; get != nil {
		g.GetClientCertificate = func(cri *gotls.CertificateRequestInfo) (*gotls.Certificate, error) {
			std := &tls.CertificateRequestInfo{
				AcceptableCAs:    cri.AcceptableCAs,
				SignatureSchemes: toStdSchemes(cri.SignatureSchemes),
				Version:          cri.Version,
			}
			setUnexported(std, "ctx", cri.Context())
			cert, err := get(std)
			if err != nil || cert == nil {
				return nil, err
			}
			return toGoCertificate(cert), nil
		}
	}
	if verify := c.VerifyConnection; verify != nil {
		g.VerifyConnection = func(cs gotls.ConnectionState) error { return verify(convertState(cs)) }
	}
	return g, nil
}

func toGoCertificate(c *tls.Certificate) *gotls.Certificate {
	g := &gotls.Certificate{
		Certificate:                 c.Certificate,
		PrivateKey:                  c.PrivateKey,
		OCSPStaple:                  c.OCSPStaple,
		SignedCertificateTimestamps: c.SignedCertificateTimestamps,
		Leaf:                        c.Leaf,
	}
	for _, s := range c.SupportedSignatureAlgorithms {
		g.SupportedSignatureAlgorithms = append(g.SupportedSignatureAlgorithms, gotls.SignatureScheme(s))
	}
	return g
}

func toStdSchemes(in []gotls.SignatureScheme) []tls.SignatureScheme {
	out := make([]tls.SignatureScheme, len(in))
	for i, s := range in {
		out[i] = tls.SignatureScheme(s)
	}
	return out
}

func fromStdSchemes(in []tls.SignatureScheme) []gotls.SignatureScheme {
	out := make([]gotls.SignatureScheme, len(in))
	for i, s := range in {
		out[i] = gotls.SignatureScheme(s)
	}
	return out
}
