<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/wordmark.png">
    <img alt="wiredin" src=".github/assets/wordmark-dark.png" width="480">
  </picture>
</p>

A TLS and HTTP client library for Go that looks and behaves like other
clients: Chrome, Firefox, Safari, OkHttp, .NET, OpenSSL and so on. It controls
the ClientHello byte for byte, and also how the client acts after it:
alerts, write shaping, renegotiation, resumption and close. Its `httpc`
package sends HTTP/1.1 and HTTP/2 requests as the same client does.

```
go get github.com/0xConstant1/wiredin
```

## What this fork changes from uTLS

- **Behaviour beyond the hello.** A profile carries a `Stack`: which alert
  each failure sends, the ClientHello's record version, how handshake records
  are packed into socket writes, where the dummy ChangeCipherSpec goes, how
  renegotiation is answered, how sessions are keyed for resumption, SNI
  rules, DHE bounds, TLS False Start, which certificate chains are refused,
  which certificate checks wait for the end of the handshake (all of them
  for .NET, the name for OkHttp on the JDK), whether application data
  records are full from the first write (OpenSSL, .NET, the JDK) or start
  small (Go), TLS 1.3 record padding (as the JDK does) and what Close sends:
  close_notify or not, after user_canceled in TLS 1.3 or in a handshake
  that timed out or still runs (as the JDK does).
  Built-ins: `OpenSSL3`, `SunJSSE25`, `BoringSSL`, `NSS`.
- **HTTP as the client speaks it.** `httpc` sends a profile's requests with its
  client's header order and case, HTTP/2 settings, priorities, HPACK choices
  and window updates, and pools, retries and closes connections as it does.
- **Handshakes that finish what the hello offers.** A server that picks
  X448, an ffdhe group, a DHE_RSA or AES-256-CBC-SHA256/384 suite,
  encrypt_then_mac, or an Ed448 or brainpool certificate gets a completed
  handshake, not an error, and delegated credentials are verified.
- **A conformance lab.** Real clients (.NET, OkHttp, curl, Chrome, Firefox
  and more) run against over fifty probe ports, and each profile's records,
  writes, alerts, closes and HTTP are diffed against theirs.
- **Weekly presets.** A scheduled job captures current Chrome, Edge,
  Firefox and Safari and opens a pull request when a hello changes; merging
  it releases.
- **Faster handshakes.** In workloads modelled on Xray, Psiphon and HTTP
  impersonation, TLS 1.3 dials are 2-12% faster than uTLS v1.8.3 (p < 0.01)
  with up to 29% fewer allocations. Data transfer is on par.

## Dialing

A `Profile` is a name, a function that returns the ClientHello spec (called
once per connection), a `Stack` and an `HTTPStack`. `Dial` gives you the TLS
connection; to send HTTP requests, use [`httpc`](#http-requests), which reads the
`HTTPStack`.

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome())
```

`Dial`, `DialContext` and `UClient` (over a `net.Conn` you already have)
return a `*wiredin.UConn`, which is a `net.Conn` with the methods of
`*tls.Conn`. The `tls.Config` is the standard one: `ServerName`, `RootCAs`,
`ClientSessionCache` and the rest work as usual, while the profile decides
what the hello offers, so `CipherSuites`, `CurvePreferences`, `NextProtos`
and the versions are ignored.

Presets: `Chrome()`, `ChromeAndroid()`, `Edge()`, `Firefox()`, `Safari()`,
`Android()` and `ChromeQUIC()`. Chrome's extensions are shuffled per connection as Chrome
does. Chrome on Android sends the same hello as `Chrome()`, so
`ChromeAndroid()` differs only in its HTTP, and every iOS browser sends
Safari's hello; `Android()` is Android apps on OkHttp 5 and the platform's TLS.

Each preset function returns the newest captured version of its browser,
so upgrading wiredin can change what it sends; `Profile.Version` says which
version it is. To keep one version, pin it:

```go
p, err := wiredin.Preset("chrome-158")     // Chrome 158, in every future release
p, err = wiredin.Preset("chrome")          // the newest, same as Chrome()
versions := wiredin.PresetVersions("chrome") // ["158", "159", ...], oldest first
```

A pinned preset sends the same hello and HTTP in every release (spec, ALPN and
both stacks), except to correct a capture that did not match the browser, which
the release notes call out. Pins are major versions and are never removed.
Versions that send the same hello share one capture: `chrome-159` is
`chrome-158`'s hello with `Version` 159.

Apps' HTTP stacks have presets too, by name only, each captured from a
client on the runtime and OpenSSL its app ships (see Conformance), with the
TLS and HTTP stacks measured against it:

| Preset | Client | Captured on | Resumes |
|---|---|---|---|
| `dotnet-10` | .NET HttpClient (Radarr, Prowlarr) | .NET 10.0.15, OpenSSL 3.5.10 | yes |
| `dotnet-6` | .NET HttpClient (Sonarr 4) | .NET 6.0.13, OpenSSL 3.5.10 | no |
| `okhttp-jvm-25` | OkHttp 4.11 on the JDK (NZBHydra2) | JDK 25.0.3, GraalVM native image | yes |
| `python-urllib-3.14` | urllib with no context (SABnzbd) | Python 3.14.11, OpenSSL 3.5.10 | no |
| `openssl-3.5` | OpenSSL's default client | OpenSSL 3.5.10 | with a session cache |

.NET drops ALPN for an origin once it has answered without h2;
`WithALPN()` with no protocols sends that hello.

`openssl-3.5` is any program that sets nothing on its OpenSSL context but
the server name; what such a program does around the hello, such as never
resuming, goes in `Profile.Stack`.

## HTTP requests

```go
c, err := httpc.New(wiredin.Chrome())
if err != nil {
	return err
}
defer c.Close()

resp, err := (&http.Client{Transport: c.RoundTripper()}).Get("https://example.com/")
```

A `Client` speaks as one profile and keeps its own connections and TLS
sessions, so make one per profile and reuse it. Through `net/http` you get
redirects and cookies, but `http.Header` has no order: the profile's own headers
go where its client puts them, and the rest sorted by name. `Do` keeps yours in
the order and case you give them:

```go
req, err := httpc.NewRequest("GET", "https://example.com/api", []httpc.Field{
	{Name: "X-Api-Key", Value: key},
	{Name: "Accept", Value: "application/json"},
}, nil)
resp, err := c.Do(ctx, req)
```

What to know before you use it:

- **The client's own headers are added for you.** The browser presets send what
  a page's same-origin `fetch()` does, so you leave out `User-Agent`, `sec-ch-ua`
  and the like. A value you do send takes the place of the preset's. To open a
  page as the address bar does, take the `-nav` stack:

  ```go
  p := wiredin.Chrome()
  p.HTTP, _ = wiredin.HTTPStackByName("chrome-nav") // firefox-nav, edge-nav, safari-nav, chrome-android-nav
  ```

- **`User-Agent` is the captured client's, on its platform.** `Chrome()` says
  Chrome 159 on Linux and `Safari()` an iPhone, and a pin such as `chrome-158`
  sends the same. To claim another version or platform, send your own
  `User-Agent`, and for Chrome and Edge `sec-ch-ua` and `sec-ch-ua-platform` to match.
  .NET adds no `User-Agent`, as its apps set their own.
- **Bodies are not decompressed.** Every preset but `python-urllib-3.14` and
  `openssl-3.5` asks for gzip, and the browsers for br and zstd as well, so decode
  by the response's `Content-Encoding`.
- **Failed requests are sent again when the client would do so.** That can
  include a POST, for a client that resends those. Every error is a
  `*httpc.RequestError` with the phase that failed and the cause.
- **There is no HTTP/3 and no WebSocket.** For a WebSocket, dial with
  `WithALPN("http/1.1")` and use the connection; for QUIC see [QUIC](#quic).

`WithProxy` goes through an `http`, `https`, `socks5` or `socks5h` proxy, or set
`Request.Proxy` for one request. `Request.Addrs` pins the addresses a connection
may use. `WithTLSConfig` sets the roots, and `WithTLSOptions` passes on the
[options](#options) below.

| Preset | HTTP measured on |
|---|---|
| `Chrome()`, `Firefox()` | Chrome 159 and Firefox 161 on Linux |
| `Edge()` | Edge 159 on Windows |
| `ChromeAndroid()`, `Safari()` | a phone each, Chrome 159 and iOS |
| `Android()` | OkHttp 5.5.1 in an app on an Android 17 emulator |
| `dotnet-10`, `dotnet-6` | .NET's HttpClient |
| `okhttp-jvm-25` | OkHttp 4.11 on the JDK |
| `python-urllib-3.14` | urllib, a connection per request |
| `openssl-3.5` | an HTTP/1.0 request, a connection each |

`Profile.HTTP` is plain data, so you can change a field, or build an `HTTPStack`
of your own. A profile without one speaks HTTP/1.1 over a new connection per
request, and `httpc.New` refuses it if its hello offers h2.
The values were measured from real clients in the [conformance lab](conformance/README.md).
Two parts are less certain:

- `Android()`'s HTTP was measured in an emulator, not on a phone.
- Safari's spelling of header names other than Accept, Authorization, Cache-Control
  and Content-Type is a guess, and so is when it slows its PINGs after
  HTTP_1_1_REQUIRED.

## Your own client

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
(JDK 25 under OkHttp, which checks the name after the handshake),
`BoringSSL()` (Chrome) and `NSS()` (Firefox). A `Stack` is a plain struct,
so you can start from a built-in and change fields:

```go
s := wiredin.OpenSSL3()
s.NoCloseNotify = false // an app that does send close_notify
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
- `WithALPN(protos...)` offers these ALPN protocols in place of the
  profile's, as a browser does for a WebSocket (`WithALPN("http/1.1")`).
  Without it, presets offer `h2`, and an HTTP/1.1 client of your own gets an
  HTTP/2 server (`httpc` speaks both). `WithALPN()` with no protocols sends no
  ALPN or ALPS.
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
for kTLS or your own record layer to carry on, with what that layer needs
to keep writing as the stack does: the record padding, the most content a
record carries, whether records are full from the first write, and the
alerts to close with. Afterwards `Read`, `Write` and `Close` return
`wiredin.ErrHandedOff` and the socket is left open.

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
- `wiredin.GREASE` in a spec list stands for the connection's GREASE value.
  A spec with `ShuffleExtensions` set sends its extensions in a new order on
  each connection, as Chrome does; `ShuffleChromeExtensions` shuffles a list
  once.
- Profile JSON names its stack (`"boringssl"`, `"nss"`, ...) and HTTP stack
  (`"chrome"`, `"okhttp5"`, ...) when they are built-in ones and lists the
  browser versions it matches; the presets are
  stored this way in `presets/`.
- `cmd/hellocap` listens for a client, saves its first ClientHello as hex
  and prints JA3 and JA4; `-quic` decrypts a QUIC Initial instead, and
  `-serve` answers every connection with tickets and saves each hello, first
  and resumed, by server name.

## Conformance

`conformance/` is a Docker Compose lab of probe servers (nginx/OpenSSL,
Python, HTTP/2 and hand-written misbehaving servers) and real clients: Chrome,
Firefox, and the HTTP stacks of Radarr, Prowlarr and Sonarr (.NET 10 and 6),
NZBHydra2 (OkHttp on GraalVM), SABnzbd (Python), plain OpenSSL and curl, each on
the runtime and OpenSSL its app's image runs. Every
connection is captured and reduced to a transcript of records, writes,
alerts and closes, and the profiles are diffed against the real clients
step for step. For HTTP a probe records every frame and header the client sent.
Edge, Safari and Chrome on Android ran on real devices, and OkHttp 5 in an app on
an Android emulator. See [conformance/README.md](conformance/README.md).

## Preset updates and releases

Every Monday the `Preset freshness` workflow installs current Google Chrome,
Microsoft Edge and Firefox on Linux (desktop Chrome and Edge send the same
hello on every platform; Chrome for Testing does not) and captures
hellos from fresh profiles with `cmd/wiredin-fresh`: six profiles for
Chrome and Edge, whose experiments are assigned per profile, and two
launches that each open four addresses for Firefox. It also captures
Safari on GitHub's newest macOS runner; each browser runs in its own job. Safari's TLS comes
with the operating system, so Safari presets are numbered by Apple's OS
version (`safari-26` is Safari on macOS and iOS 26, which send the same
hello), and a new Safari pin appears when the runner moves to a new macOS.
The captures are compared with the presets:

- a new version with a known hello is added to that preset's versions;
- a changed hello becomes a new preset file, with its capture and a diff,
  and the previous version stays pinnable;
- either way the preset keeps its HTTP stack, `User-Agent` included: the job
  captures hellos only, and HTTP is measured by hand in the lab;
- captures that disagree (a rollout in progress), or a point release that
  changes a pinned major, change nothing and are reported in an issue.

Changes go to one pull request, updated in place. Merging it runs the
`Release` workflow, which tags and publishes a release when every unreleased
commit is a preset update; otherwise the preset waits for the next release.
`Release` can also be run by hand from the Actions tab: it picks the
version from the commit subjects (`feat` raises the minor version, anything
else the patch), runs the tests, tags, and writes the release notes,
including a table of preset changes and the pins whose hello changed.
`testdata/presets-golden` holds the hello and HTTP stack of each pin, so a change to them,
from a capture or from code, fails the tests until the snapshot is updated
(`go test -run TestPresetsGolden -update-golden`), and the release notes
compare the snapshots of the two releases.

```
go run ./cmd/wiredin-fresh capture -browser chrome -exe google-chrome -out caps
go run ./cmd/wiredin-fresh update -browser chrome -captures caps
go run ./cmd/wiredin-release notes -from v0.4.0
```

## Keeping up with Go

```
go run ./cmd/wiredin-sync update go1.27.6   # merge Go's crypto/tls changes
go run ./cmd/wiredin-sync update -continue  # after resolving conflicts
go run ./cmd/wiredin-sync check             # mirror matches Go plus listed hunks
```

Go's own history is kept on the `go-upstream` branch, so updates are real
merges.
