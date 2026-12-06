package wiredin

import (
	"crypto/tls"
	"errors"
	"slices"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

func convertState(s gotls.ConnectionState) tls.ConnectionState {
	out := tls.ConnectionState{
		Version:                     s.Version,
		HandshakeComplete:           s.HandshakeComplete,
		DidResume:                   s.DidResume,
		CipherSuite:                 s.CipherSuite,
		CurveID:                     tls.CurveID(s.CurveID),
		NegotiatedProtocol:          s.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  s.NegotiatedProtocolIsMutual,
		ServerName:                  s.ServerName,
		PeerCertificates:            s.PeerCertificates,
		VerifiedChains:              s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps,
		OCSPResponse:                s.OCSPResponse,
		TLSUnique:                   s.TLSUnique,
		ECHAccepted:                 s.ECHAccepted,
		HelloRetryRequest:           s.HelloRetryRequest,
		LocalCertificate:            s.LocalCertificate,
	}
	setUnexported(&out, "ekm", s.ExportKeyingMaterial)
	return out
}

type stdError struct {
	err error
	std []error
}

func (e *stdError) Error() string   { return e.err.Error() }
func (e *stdError) Unwrap() []error { return slices.Concat(e.std, []error{e.err}) }

// convertError lets errors.As find the crypto/tls type for any mirror error in err's chain.
func convertError(err error) error {
	if err == nil {
		return nil
	}
	var std []error
	if a, ok := errors.AsType[gotls.AlertError](err); ok {
		std = append(std, tls.AlertError(a))
	}
	if r, ok := errors.AsType[gotls.RecordHeaderError](err); ok {
		std = append(std, tls.RecordHeaderError{Msg: r.Msg, RecordHeader: r.RecordHeader, Conn: r.Conn})
	}
	if v, ok := errors.AsType[*gotls.CertificateVerificationError](err); ok {
		std = append(std, &tls.CertificateVerificationError{UnverifiedCertificates: v.UnverifiedCertificates, Err: v.Err})
	}
	if r, ok := errors.AsType[*gotls.ECHRejectionError](err); ok {
		std = append(std, &tls.ECHRejectionError{RetryConfigList: r.RetryConfigList})
	}
	if len(std) == 0 {
		return err
	}
	return &stdError{err: err, std: std}
}
