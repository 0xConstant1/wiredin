// Package wiredin is Go's crypto/tls with control over the ClientHello and the client's behaviour.
//
// Dial, DialContext and UClient return a TLS connection that hellos and behaves as a
// Profile says. Package httpc sends HTTP requests over such connections, as the same
// client does; Profile.HTTP holds how, and HTTPStackByName returns the built-in stacks.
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
// A RecordSizeLimitExtension negotiates record_size_limit (RFC 8449) and the
// connection keeps to the limits both sides set. A
// DelegatedCredentialsExtension accepts a server's delegated credential (RFC
// 9345), verified against the certificate before it is used.
//
// WithFragmentation splits the ClientHello across records and socket writes.
// Handoff stops a TLS 1.3 connection and returns its record layer state, and
// TrafficKeys derives keys from its secrets, for a kernel or custom record
// layer to carry on.
//
// A Profile's Stack is how the client behaves beyond its hello: alerts,
// write shaping, renegotiation, SNI, DHE bounds, resumption, which
// certificate checks wait for the end of the handshake, record sizes, TLS
// 1.3 record padding and close. The built-in
// stacks hold what conformance measured: OpenSSL3, SunJSSE25, BoringSSL
// (Chrome's) and NSS (Firefox's).
//
// Chrome, Edge, Firefox and Safari return profiles that hello as those
// browsers do, ChromeAndroid as Chrome does with the HTTP stack of Chrome on
// Android, Android as Android apps on OkHttp 5 and the platform's TLS do, and
// ChromeQUIC as Chrome does over QUIC. Preset returns these and the presets of apps'
// clients by name. ParseClientHello turns a captured hello into a spec, MarshalSpecJSON and UnmarshalSpecJSON keep specs and profiles as versioned
// JSON, and Randomized draws a hello shape from a Seed. A Roller dials with
// the first of several profiles that works and remembers it per address. JA3
// and JA4 fingerprint a raw hello.
package wiredin
