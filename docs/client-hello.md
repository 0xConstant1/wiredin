# Build your own ClientHello

`Profile.Spec` returns a `ClientHelloSpec`: the cipher suites and extensions of the
hello, in wire order. You can write one by hand, take it from a capture, or draw one
at random.

- [Write one](#write-one)
- [Copy one from a capture](#copy-one-from-a-capture)
- [Capture a client](#capture-a-client)
- [ClientHelloSpec](#clienthellospec)
- [Extensions](#extensions)
- [Extensions of your own](#extensions-of-your-own)
- [GREASE and shuffling](#grease-and-shuffling)
- [Values Go does not have](#values-go-does-not-have)
- [Rules a spec must follow](#rules-a-spec-must-follow)
- [Fingerprints](#fingerprints)
- [Random hellos](#random-hellos)

## Write one

This is a small TLS 1.3 hello that also works with `httpc`, since it offers
`http/1.1` only:

```go
profile := wiredin.Profile{
	Name: "mine",
	Spec: func() *wiredin.ClientHelloSpec {
		return &wiredin.ClientHelloSpec{
			CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256},
			Extensions: []wiredin.Extension{
				&wiredin.SNIExtension{},
				&wiredin.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519, tls.CurveP256}},
				&wiredin.SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256,
				}},
				&wiredin.ALPNExtension{Protocols: []string{"http/1.1"}},
				&wiredin.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
				&wiredin.KeyShareExtension{Groups: []tls.CurveID{tls.X25519}},
			},
		}
	},
	Stack: wiredin.OpenSSL3(), // how it acts after the hello
}
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, profile)
```

The extensions go out in the order you list them. You give the shape, and the
connection fills in the values: the server name, the key shares, the random, the
session.

`Spec` is called once per connection. Return a new spec each time, since a
connection may change the one it gets.

To offer HTTP/2 to `httpc`, add `"h2"` to the protocols and give the profile an
[HTTP stack with an `H2`](http-stack.md).

## Copy one from a capture

`ParseClientHello` turns the bytes of a real hello into a spec of the same shape:

```go
raw, err := os.ReadFile("hello.bin")
if err != nil {
	return err
}
spec, err := wiredin.ParseClientHello(raw)
if err != nil {
	return err
}
```

It takes TLS records or a bare handshake message. GREASE stays GREASE, padding and
an empty session ID are kept, and values that belong to one connection (the random,
key shares, server name, session ID, ECH payload) are dropped.

A connection needs a fresh spec each time, so parse inside `Spec`:

```go
p := wiredin.Profile{
	Name: "captured",
	Spec: func() *wiredin.ClientHelloSpec {
		spec, _ := wiredin.ParseClientHello(raw) // checked once above
		return spec
	},
	Stack: wiredin.BoringSSL(), // pick the library the client uses
}
```

One capture cannot show everything. Capture a few connections and compare them: a
client that shuffles its extensions sends another order each time, and needs
`ShuffleExtensions`. An ECH extension's payload length can vary too.

To keep the result, [store it as JSON](profile-json.md).

## Capture a client

`cmd/hellocap` listens for a client, saves its hello as hex and prints its
fingerprints:

```sh
go run ./cmd/hellocap -out hello.hex
curl -k https://localhost:8443/       # in another terminal
```

The client reports an error, since nothing answers it. That is fine, because the
hello is all you need. Turn the hex into bytes to parse it:

```go
text, err := os.ReadFile("hello.hex")
if err != nil {
	return err
}
raw, err := hex.DecodeString(strings.TrimSpace(string(text)))
```

| Flag | Meaning | Default |
|---|---|---|
| `-addr` | the address to listen on | `127.0.0.1:8443` |
| `-out` | the file to write | `hello.hex` |
| `-quic` | read a QUIC Initial packet instead | off |
| `-serve dir` | answer every connection and write each hello to `dir` | off |
| `-ca-cert`, `-ca-key` | with `-serve`, the CA that signs the server's certificate | |

With `-serve` clients get a certificate and session tickets, so you also see the
hello they send when they resume:

```sh
go run ./cmd/hellocap -serve hellos -ca-cert ca.pem -ca-key ca.key
```

## ClientHelloSpec

| Field | Meaning | Zero value |
|---|---|---|
| `CipherSuites` | the suites in wire order | not allowed |
| `Extensions` | the extensions in wire order | none |
| `CompressionMethods` | the legacy compression methods | just `0`, as every current client |
| `NoSessionID` | sends an empty session ID, except with a TLS 1.2 ticket, whose resumption the server signals by echoing it | 32 random bytes |
| `ShuffleExtensions` | a new extension order on each connection, with GREASE, padding and `pre_shared_key` kept in place | the listed order |

The spec decides the TLS versions. Without a `SupportedVersionsExtension` the client
offers TLS 1.0 to 1.2.

## Extensions

The handshake negotiates with these. Put a pointer to each in the list, as above.

| Type | ID | Fields | Notes |
|---|---|---|---|
| `SNIExtension` | 0 | | sends `Config.ServerName`; `Stack.SNI` can leave it out |
| `StatusRequestExtension` | 5 | | asks for OCSP stapling |
| `SupportedCurvesExtension` | 10 | `Curves` | the groups, key exchange preference first |
| `SupportedPointsExtension` | 11 | `Formats` | usually `[]uint8{0}` |
| `SignatureAlgorithmsExtension` | 13 | `Schemes` | what the server may sign with |
| `ALPNExtension` | 16 | `Protocols` | such as `h2` and `http/1.1` |
| `SCTExtension` | 18 | | asks for certificate transparency timestamps |
| `PaddingExtension` | 21 | `Length` | that many zero bytes; 0 pads as BoringSSL does, to 512 bytes when the hello is 256 to 511 long |
| `EncryptThenMACExtension` | 22 | | for CBC suites (RFC 7366) |
| `ExtendedMasterSecretExtension` | 23 | | TLS 1.2 |
| `CompressCertificateExtension` | 27 | `Algorithms` | `CertCompressionZlib`, `CertCompressionBrotli`, `CertCompressionZstd` |
| `RecordSizeLimitExtension` | 28 | `Limit` | the largest record the client takes, at least 64 (RFC 8449); the connection keeps to both sides' limits |
| `DelegatedCredentialsExtension` | 34 | `Schemes` | accepts a server's delegated credential (RFC 9345) and verifies it against the certificate first |
| `SessionTicketExtension` | 35 | | TLS 1.2 tickets; carries one when there is a session |
| `PreSharedKeyExtension` | 41 | | the TLS 1.3 session; left out when there is none; must be last |
| `EarlyDataExtension` | 42 | | 0-RTT when a resumed QUIC session allows it |
| `SupportedVersionsExtension` | 43 | `Versions` | such as `tls.VersionTLS13` |
| `CookieExtension` | 44 | | places the cookie of a HelloRetryRequest; left out otherwise |
| `PSKKeyExchangeModesExtension` | 45 | `Modes` | `[]uint8{1}` is PSK with (EC)DHE; needed to resume in TLS 1.3 |
| `PostHandshakeAuthExtension` | 49 | | a later request for a client certificate is answered with none |
| `SignatureAlgorithmsCertExtension` | 50 | `Schemes` | the schemes for certificates, when they differ |
| `KeyShareExtension` | 51 | `Groups`, `ReuseX25519` | a key share per group; `ReuseX25519` repeats the hybrid's X25519 key in the X25519 share, as NSS and Go do |
| `QUICTransportParametersExtension` | 57 | | for [QUIC](quic.md) |
| `ApplicationSettingsExtension` | 17613 | `CodePoint`, `Protocols`, `Settings` | ALPS, Chrome's; `CodePoint` 17513 is the old one; `Settings` holds the client's answer per protocol |
| `GREASEECHExtension` | 0xfe0d | `CipherSuites`, `PayloadLengths` | GREASE ECH, or [real ECH](ech.md) with a config |
| `RenegotiationInfoExtension` | 0xff01 | | secure renegotiation (RFC 5746) |

Firefox's hello offers the record size limit and delegated credentials like this:

```go
exts := []wiredin.Extension{
	&wiredin.RecordSizeLimitExtension{Limit: 0x4001},
	&wiredin.DelegatedCredentialsExtension{Schemes: []tls.SignatureScheme{
		tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512, tls.ECDSAWithSHA1,
	}},
}
```

## Extensions of your own

`GenericExtension` sends any other extension with a fixed body. Its ID must be one
the table above does not have:

```go
statusV2 := &wiredin.GenericExtension{ID: 17, Data: []byte{0, 7, 2, 0, 4, 0, 0, 0, 0}}
```

If the body has to be made per connection, implement `FixedExtension`, which is two
methods:

```go
type clockExtension struct{ at time.Time }

func (*clockExtension) ExtensionID() uint16 { return 0x1234 }
func (e *clockExtension) ExtensionBody() []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(e.at.Unix()))
}
```

Return `&clockExtension{at: time.Now()}` in the list `Spec` builds. The server's
answer to such an extension is not read.

## GREASE and shuffling

`wiredin.GREASE` in a list stands for a GREASE value, drawn anew for each
connection. Lists of groups and schemes need it converted, as below.
`GREASEExtension` is the extension form, and a spec takes up to two. The
second gets another ID and a one-byte body, as BoringSSL sends them:

```go
spec := &wiredin.ClientHelloSpec{
	CipherSuites: []uint16{wiredin.GREASE, tls.TLS_AES_128_GCM_SHA256},
	Extensions: []wiredin.Extension{
		&wiredin.GREASEExtension{},
		&wiredin.SNIExtension{},
		&wiredin.SupportedCurvesExtension{Curves: []tls.CurveID{tls.CurveID(wiredin.GREASE), tls.X25519}},
		&wiredin.SignatureAlgorithmsExtension{Schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}},
		&wiredin.KeyShareExtension{Groups: []tls.CurveID{tls.CurveID(wiredin.GREASE), tls.X25519}},
		&wiredin.SupportedVersionsExtension{Versions: []uint16{wiredin.GREASE, tls.VersionTLS13}},
		&wiredin.GREASEExtension{},
	},
	ShuffleExtensions: true, // a new order each connection, as Chrome
}
```

`ShuffleChromeExtensions` shuffles a list once, for an order you want to keep.

## Values Go does not have

The handshake completes with these too, so a server may pick any of them:

- **Groups:** `X448`, `FFDHE2048`, `FFDHE3072`, `FFDHE4096`, `FFDHE6144`,
  `FFDHE8192`.
- **Signature schemes:** `MLDSA44`, `MLDSA65`, `MLDSA87`.
- **TLS 1.2 suites:** `TLS_RSA_WITH_AES_256_CBC_SHA256`,
  `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384`,
  `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384`, and with DHE_RSA
  `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384`,
  `TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256`,
  `TLS_DHE_RSA_WITH_AES_128_CBC_SHA256`, `TLS_DHE_RSA_WITH_AES_256_CBC_SHA256`,
  `TLS_DHE_RSA_WITH_AES_128_CBC_SHA` and `TLS_DHE_RSA_WITH_AES_256_CBC_SHA`.

Package [`dicttls`](../dicttls) has the IANA names and numbers of the rest. You can
offer a value wiredin does not implement by its number. The handshake then fails if
the server picks it.

## Rules a spec must follow

`Validate` checks a spec, and dialing does it for you:

- at least one cipher suite;
- each extension once, except GREASE, which may appear twice;
- `PreSharedKeyExtension` last;
- a TLS 1.3 hello with a `KeyShareExtension` has a group in it, and every group in
  it is in `SupportedCurvesExtension`, once;
- `SupportedVersionsExtension` has a real version, not only GREASE;
- an extension the table above has cannot be sent as a `GenericExtension`;
- `GREASEECHExtension` has cipher suites and payload lengths, and
  `CompressCertificateExtension` an algorithm.

```go
if err := spec.Validate(); err != nil {
	return err
}
```

## Fingerprints

```go
ja4, err := wiredin.JA4(raw)      // t13d1516h2_...
ja3, err := wiredin.JA3(raw)      // 771,4865-4866-...
hash, err := wiredin.JA3Hash(raw) // the MD5 of the JA3 string
```

They take the bytes of a hello, as `ParseClientHello` does. JA4 sorts the
extensions, so a client that shuffles keeps one JA4 while its JA3 changes every
time. A hello with QUIC transport parameters is fingerprinted as QUIC.

To see your own profile's, point it at `hellocap`.

## Random hellos

`Randomized` draws a plausible shape that matches no known client:

```go
seed, err := wiredin.NewSeed()
if err != nil {
	return err
}
p := wiredin.Randomized(seed, true) // true offers h2 and http/1.1
```

The same `Seed` always gives the same shape, so keep the seed to keep the
fingerprint. Every shape offers TLS 1.3 and leads with an X25519MLKEM768 key share.
Such a profile has no HTTP stack. For `httpc`, pass `false`, or set one with an
`H2`.

To try several profiles until one gets through, see
[Roller](dialing.md#try-several-profiles).
