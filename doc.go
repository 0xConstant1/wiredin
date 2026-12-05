// Package wiredin is Go's crypto/tls with control over the ClientHello and the client's behaviour.
//
// A profile with a GREASEECHExtension sends GREASE ECH, or real Encrypted
// Client Hello when Config.EncryptedClientHelloConfigList is set. Both hellos
// keep the spec's shape the way BoringSSL builds them: the inner hello drops
// the TLS 1.2-only extensions and names most of the rest from the outer one,
// and the outer hello carries the public name and no pre_shared_key.
//
// QUICClient runs the TLS side of a QUIC connection with crypto/tls's QUIC
// types. Its profile must offer TLS 1.3 only and carry a
// QUICTransportParametersExtension; an EarlyDataExtension offers 0-RTT on
// resumption.
//
// Chrome, Edge, Firefox and Safari return profiles that hello as those
// browsers do. ParseClientHello turns a captured hello into a spec,
// MarshalSpecJSON and UnmarshalSpecJSON keep specs and profiles as versioned
// JSON, and Randomized draws a hello shape from a Seed. A Roller dials with
// the first of several profiles that works and remembers it per address. JA3
// and JA4 fingerprint a raw hello.
package wiredin
