package tls

import "golang.org/x/crypto/cryptobyte"

func (e *SNIExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SNIExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *StatusRequestExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *StatusRequestExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *SupportedCurvesExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SupportedCurvesExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *SupportedPointsExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SupportedPointsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *SignatureAlgorithmsExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SignatureAlgorithmsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *ALPNExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *ALPNExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *PaddingExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *PaddingExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *ExtendedMasterSecretExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *ExtendedMasterSecretExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *SessionTicketExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SessionTicketExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *PreSharedKeyExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *PreSharedKeyExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *SupportedVersionsExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SupportedVersionsExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *CookieExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *CookieExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *PSKKeyExchangeModesExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *PSKKeyExchangeModesExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *SignatureAlgorithmsCertExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *SignatureAlgorithmsCertExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *KeyShareExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *KeyShareExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}

func (e *RenegotiationInfoExtension) apply(h *clientHelloMsg) error                   { return nil }
func (e *RenegotiationInfoExtension) render(b *cryptobyte.Builder, h *clientHelloMsg) {}
