package tls

import "golang.org/x/crypto/cryptobyte"

// QUICTransportParametersExtension carries the parameters set with
// QUICConn.SetTransportParameters.
type QUICTransportParametersExtension struct{}

func (*QUICTransportParametersExtension) ExtensionID() uint16 {
	return extensionQUICTransportParameters
}

func (e *QUICTransportParametersExtension) apply(h *clientHelloMsg) error { return nil }
func (e *QUICTransportParametersExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	if h.quicTransportParameters == nil {
		return
	}
	addExt(b, extensionQUICTransportParameters, func(b *cryptobyte.Builder) { b.AddBytes(h.quicTransportParameters) })
}

// EarlyDataExtension offers 0-RTT when a resumed QUIC session allows it.
type EarlyDataExtension struct{}

func (*EarlyDataExtension) ExtensionID() uint16 { return extensionEarlyData }

func (e *EarlyDataExtension) apply(h *clientHelloMsg) error { return nil }
func (e *EarlyDataExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {
	if h.earlyData {
		addExt(b, extensionEarlyData, func(*cryptobyte.Builder) {})
	}
}

// UQUICClient is QUICClient with the ClientHello rendered from spec.
func UQUICClient(config *QUICConfig, spec *ClientHelloSpec, stack Stack) *QUICConn {
	return newQUICConn(UClientWithStack(nil, config.TLSConfig, spec, stack), config)
}
