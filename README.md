# wiredin

A fork of Go's `crypto/tls` for clients that must look and behave like other
TLS stacks: Chrome, Firefox, OkHttp/JSSE, .NET, OpenSSL and so on.

Go's `crypto/tls` is mirrored unmodified in `internal/gotls`, synced from Go's
releases by `cmd/wiredin-sync`, which keeps Go's commit history on the
`go-upstream` branch. Our code lives beside it in `u_*.go` files; the few
edits Go's files need are marked `// [wiredin]`, listed in `upstream/hunks.txt`
and checked by `wiredin-sync check`.

## Use

```go
profile := wiredin.Profile{Name: "mine", Spec: func() *wiredin.ClientHelloSpec {
	return &wiredin.ClientHelloSpec{
		CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256},
		Extensions: []wiredin.Extension{
			&wiredin.SNIExtension{},
			&wiredin.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519}},
			&wiredin.SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}},
			&wiredin.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
			&wiredin.KeyShareExtension{Groups: []tls.CurveID{tls.X25519}},
		},
	}
}}
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, profile)
```

The `Config` is a standard `crypto/tls.Config`; the profile decides what the
ClientHello offers. The same profile is exercised by `example_test.go`.

Beyond the hello, a profile's `Stack` reproduces the client's behaviour:
alerts, write shaping, renegotiation, SNI, resumption and close, measured for
OpenSSL 3, SunJSSE, BoringSSL (Chrome) and NSS (Firefox). The package also
has Chrome, Edge, Firefox, Safari and Chrome-over-QUIC presets, real and
GREASE ECH, a QUIC client, ClientHello parsing and JSON specs, seeded
randomized hellos, a roller, JA3/JA4, ClientHello fragmentation,
record_size_limit, delegated credentials, and a record layer handoff. See
`doc.go`.

`conformance/` captures what real clients do on the wire, in three tiers
(stack clients, real apps, real browsers), and checks the profiles against
them.
