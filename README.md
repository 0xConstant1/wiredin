<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/wordmark.png">
    <img alt="wiredin" src=".github/assets/wordmark-dark.png" width="480">
  </picture>
</p>

A TLS client library for Go that looks and behaves like other TLS stacks:
Chrome, Firefox, Safari, OkHttp/JSSE, .NET, OpenSSL and so on. It controls
the ClientHello byte for byte, and also how the client acts after it:
alerts, write shaping, renegotiation, resumption and close.

```
go get github.com/0xConstant1/wiredin
```

## What this fork changes from uTLS

[uTLS](https://github.com/refraction-networking/utls) is a long-lived fork
of `crypto/tls` with its own copy of every type. This module is a rebuild on
the same idea with different foundations:

- **Synced with Go, not hand-merged.** Go's `crypto/tls` is mirrored
  unmodified in `internal/gotls` and updated from Go's releases by
  `cmd/wiredin-sync`. Our code lives beside it in `u_*.go` files; the few edits
  Go's own files need are marked `// [wiredin]`, listed in `upstream/hunks.txt`
  and checked by `wiredin-sync check`. A Go security fix is one `wiredin-sync
  update` away.
- **Standard types.** You pass a `*crypto/tls.Config` and get a
  `crypto/tls.ConnectionState`, `tls.QUICConfig`, `tls.SessionState` and so
  on. There is no parallel `wiredin.Config`.
- **Behaviour beyond the hello.** A profile carries a `Stack`: which alert
  each failure sends, how handshake records are packed into socket writes,
  where the dummy ChangeCipherSpec goes, how renegotiation is answered, how
  sessions are keyed for resumption, SNI rules, DHE bounds, TLS False Start,
  which certificate chains are refused and whether close_notify is sent.
  The built-in stacks (`OpenSSL3`, `SunJSSE25`, `BoringSSL`, `NSS`) were
  measured against the real clients in `conformance/`.
- **What the hello offers, the handshake can finish.** The algorithm tables
  cover what real clients offer and Go does not: X448 and the ffdhe groups,
  DHE_RSA and CBC-SHA256/384 suites, encrypt_then_mac, more signature
  schemes, and Ed448, brainpool and ML-DSA certificates. A server that picks
  one of them gets a completed handshake, not an error.
- **More of TLS.** record_size_limit is negotiated and enforced, delegated
  credentials are verified, the ClientHello can be fragmented, a finished
  TLS 1.3 connection can be handed to kTLS or another record layer, and QUIC
  clients get spec-rendered hellos.
- **Tested against the real thing.** Browser presets are byte-compared with
  captured hellos; the conformance lab runs real clients, apps and
  headless browsers against over twenty probe servers and checks the
  profiles against them step for step.

## Dialing

A `Profile` is a name, a function that returns the ClientHello spec (called
once per connection) and a `Stack`.

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome())
```

`Dial`, `DialContext` and `UClient` (over a `net.Conn` you already have)
return a `*wiredin.UConn`, which is a `net.Conn` with the methods of
`*tls.Conn`. The `tls.Config` is the standard one: `ServerName`, `RootCAs`,
`ClientSessionCache`, `NextProtos` and the rest work as usual, while the
profile decides what the hello offers.

Presets: `Chrome()`, `Edge()`, `Firefox()`, `Safari()`, `Android()` and
`ChromeQUIC()`. Chrome's extensions are shuffled per connection as Chrome
does. Chrome on Android sends the same hello as `Chrome()`, and every iOS
browser sends Safari's; `Android()` is Android apps on the platform's TLS,
such as OkHttp.

### Your own hello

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

The extensions are sent in the order listed. Values the handshake fills in
(the server name, key shares, the session, the PSK binders) come from the
`Config` and the connection. `example_test.go` runs this profile against a
test server.

The spec can offer anything in the package's constants, including the ones
`crypto/tls` lacks: `wiredin.X448`, `wiredin.FFDHE2048`…`FFDHE8192`,
`wiredin.MLDSA44/65/87`, `wiredin.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`,
`wiredin.TLS_RSA_WITH_AES_256_CBC_SHA256` and others.

`PaddingExtension{}` pads as BoringSSL does; `PaddingExtension{Length: n}`
sends `n` zero bytes. `NoSessionID: true` sends an empty session ID, except
when offering a TLS 1.2 session ticket, whose resumption the server signals
by echoing the session ID. `ParseClientHello` keeps both from a capture.

### Stacks

```go
p := wiredin.Profile{Name: "okhttp", Spec: mySpec, Stack: wiredin.SunJSSE25()}
```

The zero `Stack` is Go's behaviour. Built-ins: `OpenSSL3()`, `SunJSSE25()`
(JDK 25), `BoringSSL()` (Chrome) and `NSS()` (Firefox). A `Stack` is a
plain struct, so you can start from a built-in and change fields:

```go
s := wiredin.OpenSSL3()
s.NoCloseNotify = true
```

Under a built-in stack the client renegotiates whenever the server supports
secure renegotiation (RFC 5746), as those clients do, and `Config.Renegotiation`
is not consulted; the zero stack follows `Config.Renegotiation` as `crypto/tls`
does.

## ECH

Put a `&wiredin.GREASEECHExtension{}` in the spec. Without an ECH config it
sends GREASE ECH, as browsers do; with
`Config.EncryptedClientHelloConfigList` set it sends real Encrypted Client
Hello. The inner and outer hellos keep the spec's shape the way BoringSSL
builds them.

## QUIC

```go
q, err := wiredin.QUICClient(&tls.QUICConfig{TLSConfig: cfg}, wiredin.ChromeQUIC())
q.SetTransportParameters(params)
err = q.Start(ctx)
for ev := q.NextEvent(); ev.Kind != tls.QUICNoEvent; ev = q.NextEvent() {
	// as with tls.QUICConn
}
```

`*wiredin.QUICConn` is used exactly like `*tls.QUICConn` (`HandleData`,
`NextEvent`, `StoreSession`, `ConnectionState`), so it drops into a QUIC
implementation that drives `crypto/tls`. The profile must offer TLS 1.3
only and carry a `QUICTransportParametersExtension`; an
`EarlyDataExtension` offers 0-RTT on resumption.

## Options

```go
conn, err := wiredin.Dial("tcp", addr, cfg, p,
	wiredin.WithFragmentation(wiredin.Fragmentation{RecordSize: 64, SegmentSize: 16, Delay: 5 * time.Millisecond}),
)
```

- `WithFragmentation` splits the ClientHello into handshake records of at
  most `RecordSize` bytes and the socket writes carrying it into writes of
  at most `SegmentSize` bytes, `Delay` apart. Zero turns either off.
- `WithServerNameToVerify(name)` sends `Config.ServerName` in SNI but
  verifies the certificate for `name`.
- `WithSkipTimeVerify()` verifies the chain as of the leaf's expiry instead
  of now.
- `WithSessionID(f)` lets `f` choose the first ClientHello's session ID once
  the rest is rendered. `f` gets the hello's random, the message with its
  session ID zeroed, and `ECDH` with the hello's X25519 key share, as
  protocols that authenticate in the session ID (such as REALITY) need. It
  cannot be combined with resumption or ECH.
- `UConn.HandshakeHellos()` returns the ClientHello and ServerHello messages
  while the handshake runs, for the verification callbacks.
- `WithServerSchemes(schemes...)` lets the server sign a TLS 1.3 handshake
  with schemes the hello doesn't offer. A REALITY client needs
  `WithServerSchemes(tls.Ed25519)`: REALITY's server signs with Ed25519,
  which browser hellos don't offer and wiredin otherwise refuses, as browsers
  do. `conformance/reality` runs these options against Xray's REALITY server.
- `WithSession(s)` offers the session `s` instead of what
  `Config.ClientSessionCache` holds; new tickets still go to the cache.
- `NewSession(SessionParams{...})` makes a session from its parts (ticket or
  PSK identity, version, cipher suite, secret), for one a client shares with
  a server out of band. It holds no certificates, so resuming it checks none.
- `WithClientRandom(r)` sends the 32 bytes `r` as the ClientHello's random,
  as protocols that signal in the random need.

## record_size_limit and delegated credentials

```go
&wiredin.RecordSizeLimitExtension{Limit: 0x4001},
&wiredin.DelegatedCredentialsExtension{Schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}},
```

With `RecordSizeLimitExtension` the connection keeps to the limits both
sides negotiate (RFC 8449). With `DelegatedCredentialsExtension` a server's
delegated credential (RFC 9345) is verified against its certificate before
its key checks the CertificateVerify. Firefox's preset offers both.

## Handing off the record layer

```go
h, err := conn.Handoff()
key, iv, err := wiredin.TrafficKeys(h.CipherSuite, h.WriteSecret)
```

`Handoff` stops a TLS 1.3 connection after the handshake and returns its
traffic secrets, sequence numbers, any data already read and the socket,
for kTLS or your own record layer to carry on. Afterwards `Read`, `Write`
and `Close` return `wiredin.ErrHandedOff` and the socket is left open.

## Capturing, storing and varying hellos

```go
spec, err := wiredin.ParseClientHello(raw)       // a captured hello, records or bare message
b, err := wiredin.MarshalProfileJSON(profile)    // versioned JSON, IANA names
p, err := wiredin.UnmarshalProfileJSON(b)
fp, err := wiredin.JA4(raw)                      // also wiredin.JA3, wiredin.JA3Hash
```

- `ParseClientHello` turns a captured hello into a spec that renders the
  same shape; GREASE stays GREASE and per-connection values are dropped.
- `MarshalSpecJSON`/`UnmarshalSpecJSON` do the same for a bare spec.
- `Randomized(seed, alpn)` draws a plausible hello shape from a `Seed`
  (`NewSeed()`); the same seed gives the same shape. Every shape leads with
  an X25519MLKEM768 key share, so it also suits REALITY.
- `NewRoller(profiles...).Dial(ctx, "tcp", addr, cfg)` tries profiles until
  one completes a handshake and remembers the winner per address.
- `wiredin.GREASE` in a spec list stands for the connection's GREASE value,
  and `ShuffleChromeExtensions` orders extensions as Chrome does.
- `cmd/hellocap` listens for a client, saves its first ClientHello as hex
  and prints JA3 and JA4; `-quic` decrypts a QUIC Initial instead.

## Conformance

`conformance/` is a Docker Compose lab of probe servers (nginx/OpenSSL,
Python, HTTP/2 and hand-written misbehaving servers) and real clients: .NET,
OkHttp, Python, curl, Prowlarr, NZBHydra2, NZBGet, Chrome and Firefox. Every
connection is captured and reduced to a transcript of records, writes,
alerts and closes, and the profiles are diffed against the real clients
step for step. See [conformance/README.md](conformance/README.md).

## Keeping up with Go

```
go run ./cmd/wiredin-sync update go1.27.5   # merge Go's crypto/tls changes
go run ./cmd/wiredin-sync update -continue  # after resolving conflicts
go run ./cmd/wiredin-sync check             # mirror matches Go plus listed hunks
```

Go's own history is kept on the `go-upstream` branch, so updates are real
merges.
