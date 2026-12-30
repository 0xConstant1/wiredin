<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/wordmark.png">
    <img alt="wiredin" src=".github/assets/wordmark-dark.png" width="480">
  </picture>
</p>

An HTTP and TLS client library for Go that looks and behaves like other
clients: Chrome, Firefox, Safari, OkHttp, .NET, OpenSSL and so on. Pick a client,
and your requests go out as that client sends them, from the first byte of the TLS
handshake to the order of the headers.

```
go get github.com/0xConstant1/wiredin
```

Send a request as Chrome does:

```go
c, err := httpc.New(wiredin.Chrome())
if err != nil {
	return err
}
defer c.Close()

resp, err := (&http.Client{Transport: c.RoundTripper()}).Get("https://example.com/")
```

## Guides

| I want to | Example | Guide |
|---|---|---|
| send HTTP requests as a client does | [below](#send-http-requests) | [Sending HTTP requests](docs/http.md) |
| open a WebSocket as a browser does | [below](#open-a-websocket) | [WebSockets](docs/http.md#websockets) |
| pick or pin a client | [below](#pick-a-client) | [Presets](docs/presets.md) |
| get just the TLS connection | [below](#open-a-tls-connection) | [Dialing](docs/dialing.md) |
| build my own HTTP behaviour | [below](#build-your-own-http-behaviour) | [HTTP behaviour](docs/http-stack.md) |
| build my own ClientHello | [below](#build-your-own-clienthello) | [ClientHello](docs/client-hello.md) |
| build my own TLS behaviour | [below](#build-your-own-tls-behaviour) | [TLS behaviour](docs/tls-stack.md) |
| keep a client in a file | [below](#keep-a-client-in-a-file) | [Profiles as JSON](docs/profile-json.md) |
| hide the server name with ECH | [below](#ech) | [ECH](docs/ech.md) |
| use it under QUIC | [below](#quic) | [QUIC](docs/quic.md) |
| take over the record layer | [below](#hand-off-the-record-layer) | [Handoff](docs/handoff.md) |

## What this fork changes from uTLS

**It adds an HTTP layer.** uTLS stops at the TLS connection. `httpc` sends your
requests over it as the profile's client does:

- the client's header order and case, and the headers it adds by itself;
- its HTTP/2 settings, priorities, HPACK choices, window updates and pings;
- how it pools, reuses, retries and closes connections;
- how it opens, frames and closes WebSockets.

It works as a `net/http` transport or on its own, and through HTTP and SOCKS5
proxies.

**It behaves like the client after the hello.** A profile's [`Stack`](docs/tls-stack.md)
sets the alerts, record sizes, socket writes, renegotiation, resumption and
close of OpenSSL, the JDK, BoringSSL or NSS.

**It finishes the handshakes its hello offers.** A server that picks X448, an
ffdhe group, a DHE_RSA or AES-256-CBC-SHA256/384 suite, encrypt_then_mac, or an
Ed448 or brainpool certificate gets a completed handshake, not an error, and
delegated credentials are verified.

**Its presets are checked and kept current.** A [conformance lab](#conformance)
runs real clients against over fifty probe ports and diffs each profile's
records, writes, alerts, closes and HTTP against theirs. A weekly job captures
current Chrome, Edge, Firefox and Safari and opens a pull request when a hello
changes.

**Its handshakes are faster.** In workloads modelled on Xray, Psiphon and HTTP
impersonation, TLS 1.3 dials are 2-12% faster than uTLS v1.8.3 (p < 0.01)
with up to 29% fewer allocations. Data transfer is on par.

## Send HTTP requests

With `net/http` you keep its redirects and cookies, as in the example at the top.
With `Do`, your headers also keep their order and case:

```go
req, err := httpc.NewRequest("GET", "https://example.com/api", []httpc.Field{
	{Name: "X-Api-Key", Value: "secret"},
	{Name: "Accept", Value: "application/json"},
}, nil)
if err != nil {
	return err
}
resp, err := c.Do(ctx, req)
```

- **The client's own headers are added for you**, `User-Agent` included. Send one
  yourself to replace it.
- **Bodies arrive as the server sent them**, often compressed. Pass
  `httpc.WithDecompression()` to `httpc.New` to have them decoded.
- **Failed requests are sent again when the real client would do so**, which can
  include a `POST`.
- **There is no HTTP/3.**

Through a proxy:

```go
proxy, err := url.Parse("socks5h://127.0.0.1:1080")
if err != nil {
	return err
}
c, err := httpc.New(wiredin.Firefox(), httpc.WithProxy(proxy))
```

[Sending HTTP requests](docs/http.md) covers bodies, proxies, errors, retries,
timeouts and every option.

## Open a WebSocket

```go
req, err := httpc.NewRequest("GET", "wss://example.com/chat", nil, nil)
if err != nil {
	return err
}
ws, err := c.DialWebSocket(ctx, req)
if err != nil {
	return err
}
defer ws.CloseNow()

if err := ws.Write(ctx, httpc.MessageText, []byte("hello")); err != nil {
	return err
}
_, msg, err := ws.Read(ctx)
```

The handshake, the frames and the close are the client's own. With a
browser's profile a WebSocket also goes over HTTP/2 where the browser's would.
[WebSockets](docs/http.md#websockets) covers messages, closing, errors and limits.

## Pick a client

```go
p := wiredin.Safari()                      // the newest Safari captured
p, err := wiredin.Preset("chrome-158")     // Chrome 158, in every future release
p, err = wiredin.Preset("dotnet-10")       // .NET 10's HttpClient
```

| Preset | Client |
|---|---|
| `Chrome()`, `ChromeAndroid()`, `Edge()`, `Firefox()`, `Safari()` | the browsers |
| `Android()` | Android apps on OkHttp 5 |
| `ChromeQUIC()` | Chrome over QUIC, TLS only |
| `dotnet-10`, `dotnet-6` | .NET's HttpClient |
| `okhttp-jvm-25` | OkHttp 4 on the JDK |
| `python-urllib-3.14` | Python's urllib |
| `openssl-3.5` | a plain OpenSSL program |
| `curl-8.23` | the curl command-line tool |
| `prowlarr-3.1`, `nzbhydra2-9.4`, `nzbget-26.3`, `sabnzbd-5.2` | those apps, with their own headers |

The browser presets send what a page's `fetch()` does. To open a page as the address
bar does, swap the HTTP stack:

```go
p := wiredin.Chrome()
p.HTTP, _ = wiredin.HTTPStackByName("chrome-nav")
```

[Presets](docs/presets.md) has the versions, what each was measured on, and its
limits.

## Open a TLS connection

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome())
```

`conn` is a `net.Conn` with the methods of `*tls.Conn`, and the `tls.Config` is the
standard one. The profile decides what the hello offers, so the server may pick
HTTP/2. For your own HTTP/1.1, offer only that:

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome(),
	wiredin.WithALPN("http/1.1"))
```

[Dialing](docs/dialing.md) covers resumption, splitting the ClientHello, checking
another name, REALITY-style authentication, trying several profiles, and every
option.

## Build your own HTTP behaviour

`Profile.HTTP` is plain data. This client writes its headers in an order of its own
and keeps idle connections for a minute:

```go
p, err := wiredin.Preset("openssl-3.5") // a hello without HTTP/2
if err != nil {
	return err
}
p.HTTP = wiredin.HTTPStack{
	H1: wiredin.H1Stack{Headers: wiredin.HeaderTemplate{
		{Name: "Host", Kind: wiredin.FieldComputed, Pin: true},
		{Name: "User-Agent", Value: "acme-sync/2.1", Kind: wiredin.FieldDefault, Pin: true},
		{Kind: wiredin.FieldCaller}, // your request's headers go here
		{Name: "Content-Length", Kind: wiredin.FieldComputed},
	}},
	Conn: wiredin.ConnPolicy{IdleTimeout: time.Minute},
}
c, err := httpc.New(p)
```

[HTTP behaviour](docs/http-stack.md) builds a client with HTTP/2 step by step and
documents every field: settings, priorities, HPACK, windows, pings, retries, GOAWAY
and connection reuse.

## Build your own ClientHello

List the extensions in the order they should go out:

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

Or copy a real client's from its bytes:

```go
spec, err := wiredin.ParseClientHello(raw)
```

[ClientHello](docs/client-hello.md) lists every extension and its fields, and covers
capturing a client, GREASE, shuffling, JA3 and JA4, and random hellos.

## Build your own TLS behaviour

`Profile.Stack` is what the client does around and after its hello. Start from the
library it uses and change what differs:

```go
s := wiredin.OpenSSL3() // or SunJSSE25, BoringSSL, NSS
s.NoCloseNotify = false // this program does send close_notify
p := wiredin.Profile{Name: "my-app", Spec: mySpec, Stack: s}
```

[TLS behaviour](docs/tls-stack.md) documents every field: alerts, socket writes,
record sizes and padding, certificate checks, resumption, renegotiation and close.

## Keep a client in a file

```go
b, err := wiredin.MarshalProfileJSON(p)
p, err = wiredin.UnmarshalProfileJSON(b)
```

[Profiles as JSON](docs/profile-json.md) documents the format, which you can also
write by hand.

## ECH

The browser presets that send GREASE ECH send the real thing once you give them the
server's config:

```go
cfg := &tls.Config{EncryptedClientHelloConfigList: configList}
conn, err := wiredin.Dial("tcp", "secret.example:443", cfg, wiredin.Chrome())
```

[ECH](docs/ech.md) covers your own hello and what to do when the server rejects it.

## QUIC

`QUICClient` is used like `tls.QUICClient`, so it fits a QUIC implementation that
drives `crypto/tls`:

```go
q, err := wiredin.QUICClient(&tls.QUICConfig{TLSConfig: cfg}, wiredin.ChromeQUIC())
```

[QUIC](docs/quic.md) shows the event loop, 0-RTT and your own QUIC hello.

## Hand off the record layer

Take the keys and the socket after the handshake, for kTLS or a record layer of your
own:

```go
h, err := conn.Handoff()
if err != nil {
	return err
}
key, iv, err := wiredin.TrafficKeys(h.CipherSuite, h.WriteSecret)
```

[Handoff](docs/handoff.md) lists what you get and what to do with it.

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

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers how presets are updated and released,
and how wiredin follows Go's `crypto/tls`.

## Thanks

wiredin began as a fork of [uTLS](https://github.com/refraction-networking/utls).
Thank you to its authors, maintainers and contributors, who showed that a Go
program can send another client's ClientHello and have kept that work open for
everyone. Their work made this project possible.
