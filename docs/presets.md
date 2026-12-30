# Presets

A preset is a ready-made `Profile`: one real client's ClientHello, its TLS
behaviour and its HTTP behaviour. Start with one of these before you build your
own.

- [Pick a preset](#pick-a-preset)
- [Pin a version](#pin-a-version)
- [Change a preset](#change-a-preset)
- [HTTP stacks by name](#http-stacks-by-name)
- [What each preset is measured on](#what-each-preset-is-measured-on)
- [Limits](#limits)

## Pick a preset

Browsers and Android have a function each:

```go
p := wiredin.Firefox()
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, p)
```

| Function | Hello | HTTP |
|---|---|---|
| `Chrome()` | Chrome over TCP, extensions shuffled per connection | Chrome on Linux |
| `ChromeAndroid()` | the same as `Chrome()` | Chrome on Android |
| `Edge()` | Chrome's without `trust_anchors` | Edge on Windows |
| `Firefox()` | Firefox | Firefox on Linux |
| `Safari()` | Safari on iOS and macOS, and every other browser on iOS | Safari on an iPhone |
| `Android()` | Android apps that use the platform's TLS | OkHttp 5 |
| `ChromeQUIC()` | Chrome over QUIC, for [`QUICClient`](quic.md) only | none |

Apps' HTTP clients are found by name:

```go
p, err := wiredin.Preset("dotnet-10")
```

| Name | Client | Captured on | Resumes TLS sessions |
|---|---|---|---|
| `dotnet-10` | .NET HttpClient (Radarr, Prowlarr) | .NET 10.0.15, OpenSSL 3.5.10 | yes |
| `dotnet-6` | .NET HttpClient (Sonarr 4) | .NET 6.0.13, OpenSSL 3.5.10 | no |
| `okhttp-jvm-25` | OkHttp 4.11 on the JDK (NZBHydra2) | JDK 25.0.3, GraalVM native image | yes |
| `python-urllib-3.14` | urllib with no context | Python 3.14.11, OpenSSL 3.5.10 | no |
| `openssl-3.5` | OpenSSL's default client | OpenSSL 3.5.10 | with a session cache |
| `curl-8.23` | the curl command-line tool | curl 8.23.0, OpenSSL 3.5.10 | yes |
| `prowlarr-3.1` | Prowlarr, to a Newznab indexer | Prowlarr 3.1.0.5799, .NET 10.0.15 | yes |
| `nzbhydra2-9.4` | NZBHydra2, to an indexer's API | NZBHydra2 9.4.0, native image | yes |
| `nzbget-26.3` | NZBGet, fetching an NZB or a feed | NZBGet 26.3, OpenSSL 3.5.9 | no |
| `sabnzbd-5.2` | SABnzbd, fetching an NZB or a feed | SABnzbd 5.2.1, Python 3.14.11, OpenSSL 3.5.10 | no |
| `sabnzbd-search-5.2` | SABnzbd, searching an indexer | the same | no |
| `sabnzbd-news-5.2` | SABnzbd, to a news server; TLS only | the same | no |

`openssl-3.5` is any program that sets nothing on its OpenSSL context but the
server name. If your program does more than that around the hello, such as never
resuming, say so in [`Profile.Stack`](tls-stack.md).

### Prowlarr, NZBHydra2, NZBGet and SABnzbd

The last six presets are whole apps. They send the app's own headers, `User-Agent`
included, so a request needs nothing but its URL:

```go
p, err := wiredin.Preset("prowlarr-3.1")
if err != nil {
	return err
}
c, err := httpc.New(p)
if err != nil {
	return err
}
req, err := httpc.NewRequest("GET", "https://indexer.example/api?t=caps&apikey=KEY", nil, nil)
```

Each has something to know:

- **Prowlarr** sends a `traceparent` header. Its requests for one search share a trace ID,
  and each has a span ID of its own. The preset makes both up for every request. To group
  requests as Prowlarr does, send your own `traceparent`.
- **NZBHydra2** downloads NZBs with fewer headers and a `User-Agent` without its version.
  The preset is its API requests. For downloads, use the HTTP stack `nzbhydra2-nzb`:

  ```go
  p, err := wiredin.Preset("nzbhydra2-9.4")
  if err != nil {
  	return err
  }
  p.HTTP, _ = wiredin.HTTPStackByName("nzbhydra2-nzb")
  ```

- **NZBGet** opens a connection for each request, speaks HTTP/1.0 and sends every header
  line in a TLS record of its own. Its news server connections send the same hello.

- **SABnzbd** has a preset for each of its three clients, as each sends a hello of its own.
  `sabnzbd-5.2` fetches NZBs. A feed gets other headers, so use the HTTP stack `sabnzbd-rss`
  for one:

  ```go
  p, err := wiredin.Preset("sabnzbd-5.2")
  if err != nil {
  	return err
  }
  p.HTTP, _ = wiredin.HTTPStackByName("sabnzbd-rss")
  ```

  `sabnzbd-search-5.2` is the search built into SABnzbd 5.2. It reuses a connection only for
  a redirect to the same host, so follow one at once: the connection closes 4 ms after its
  last response. `sabnzbd-news-5.2` is for [`Dial`](dialing.md), not `httpc`:

  ```go
  p, err := wiredin.Preset("sabnzbd-news-5.2")
  if err != nil {
  	return err
  }
  conn, err := wiredin.Dial("tcp", "news.example:563", &tls.Config{}, p)
  ```

All four follow redirects. wiredin does not, so send the next request yourself. What
Prowlarr and SABnzbd send with it differs:

| App | Cookie the redirect set | `Authorization`, when the redirect goes to another host |
|---|---|---|
| Prowlarr | sent, even to another host, then forgotten | not measured |
| SABnzbd, an NZB or a feed | not sent | sent |
| SABnzbd, a search | sent to the same host | not sent |

## Pin a version

A function such as `Chrome()` returns the newest version captured, so upgrading
wiredin can change what it sends. `Profile.Version` says which version you got.
Pin one to keep it:

```go
p, err := wiredin.Preset("chrome-158") // Chrome 158, in every future release
if err != nil {
	return err // no such preset
}
fmt.Println(p.Name, p.Version) // chrome 158
```

`Preset("chrome")`, without a version, is the newest, the same as `Chrome()`.
`PresetVersions` lists what you can pin, oldest first:

```go
for _, v := range wiredin.PresetVersions("chrome") {
	fmt.Println("chrome-" + v)
}
```

The names to use with both are `chrome`, `chrome-quic`, `edge`, `firefox`,
`safari`, `android`, `dotnet`, `okhttp-jvm`, `python-urllib`, `openssl`,
`curl`, `prowlarr`, `nzbhydra2`, `nzbget`, `sabnzbd`, `sabnzbd-search` and
`sabnzbd-news`.

A pinned preset sends the same hello and HTTP in every release, except when a
capture turns out not to match the client. The release notes call that out. Pins
are never removed. They are major versions: Safari's is the version of Apple's
OS, `android`'s is the Android release, and an app preset's is its runtime. Presets named
after an app have the app's own version.

Versions that send the same hello share one capture. `chrome-159` is
`chrome-158`'s hello with `Version` 159.

## Change a preset

A `Profile` is a plain struct, and each call returns a copy of its own. Change
what you need and pass it on:

```go
p := wiredin.Chrome()
p.HTTP.Conn.IdleTimeout = time.Minute // close idle connections after a minute
c, err := httpc.New(p)
```

`Spec` is a function that is called once per connection. To change the hello, wrap
it:

```go
p := wiredin.Firefox()
base := p.Spec
p.Spec = func() *wiredin.ClientHelloSpec {
	s := base()
	s.Extensions = slices.DeleteFunc(s.Extensions, func(e wiredin.Extension) bool {
		_, ok := e.(*wiredin.RecordSizeLimitExtension)
		return ok
	})
	return s
}
```

A changed preset no longer matches the client it came from. [Your own
ClientHello](client-hello.md), [TLS behaviour](tls-stack.md) and [HTTP
behaviour](http-stack.md) explain every field.

## HTTP stacks by name

`HTTPStackByName` returns a built-in `HTTPStack` to assign to `Profile.HTTP`. The
browsers have two each. The plain name sends what a page's same-origin `fetch()`
does, and `-nav` what the address bar does when it opens a page:

```go
p := wiredin.Chrome()
nav, ok := wiredin.HTTPStackByName("chrome-nav")
if !ok {
	return errors.New("no such stack")
}
p.HTTP = nav
```

| Name | Client | Used by |
|---|---|---|
| `chrome`, `chrome-nav` | Chrome on Linux | `Chrome()` |
| `chrome-android`, `chrome-android-nav` | Chrome on Android | `ChromeAndroid()` |
| `edge`, `edge-nav` | Edge on Windows | `Edge()` |
| `firefox`, `firefox-nav` | Firefox on Linux | `Firefox()` |
| `safari`, `safari-nav` | Safari on an iPhone | `Safari()` |
| `okhttp5` | OkHttp 5.5.1 | `Android()` |
| `okhttp4` | OkHttp 4.11 | `okhttp-jvm-25` |
| `dotnet` | .NET 10 | `dotnet-10` |
| `dotnet6` | .NET 6 | `dotnet-6` |
| `urllib` | Python's urllib | `python-urllib-3.14` |
| `http10` | a hand-written HTTP/1.0 client | `openssl-3.5` |
| `curl` | curl 8.23.0, the command-line tool | `curl-8.23` |
| `prowlarr` | Prowlarr 3.1 | `prowlarr-3.1` |
| `nzbhydra2` | NZBHydra2 9.4, to an indexer's API | `nzbhydra2-9.4` |
| `nzbhydra2-nzb` | NZBHydra2 9.4, downloading an NZB | |
| `nzbget` | NZBGet 26.3 | `nzbget-26.3` |
| `sabnzbd` | SABnzbd 5.2, fetching an NZB | `sabnzbd-5.2` |
| `sabnzbd-rss` | SABnzbd 5.2, reading a feed | |
| `sabnzbd-search` | SABnzbd 5.2, searching an indexer | `sabnzbd-search-5.2` |

The hello and the HTTP stack have to agree. A hello that offers `h2` needs a stack
with an `H2`, and `httpc.New` refuses the profile otherwise.

## What each preset is measured on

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
| `curl-8.23` | curl on Alpine Linux |
| `prowlarr-3.1`, `nzbhydra2-9.4`, `nzbget-26.3`, `sabnzbd-5.2`, `sabnzbd-search-5.2` | each app in its Docker image, against an indexer that records it |

WebSockets were measured on Chrome 159, Firefox 161, Safari 27.2 on iOS, .NET 10,
OkHttp 4.11 and curl 8.23.0. Edge and Chrome on Android open theirs as Chrome does, `Android()` as OkHttp
4.11 and `dotnet-6` as .NET 10, none of which was measured. The other presets open none.

The measurements come from the [conformance lab](../conformance/README.md), which
runs the real clients against servers that record everything they send.
[CONTRIBUTING.md](../CONTRIBUTING.md) explains how new browser versions are added.

## Limits

- **`User-Agent` is the captured client's, on its platform.** `Chrome()` says
  Chrome 159 on Linux and `Safari()` an iPhone, and a pin such as `chrome-158`
  sends the same. To claim another version or platform, send your own
  `User-Agent`, and for Chrome and Edge `sec-ch-ua` and `sec-ch-ua-platform` to
  match. The .NET presets add no `User-Agent`, as its apps set their own.
- **`curl-8.23` is curl on OpenSSL 3.5**, as Alpine Linux ships it. curl on another
  TLS library, as on Windows or macOS, sends another hello. A client is one run of
  curl: its connections are reused and its sessions resumed, where a new curl process
  starts fresh. For that, make a new client. Over TLS 1.2 curl resumes by session ID,
  which wiredin does not, so there each connection does a full handshake. Like curl
  without `--compressed`, it sends no `Accept-Encoding`.
- **The Prowlarr, NZBHydra2, NZBGet and SABnzbd presets are GET requests**, all these apps
  send an indexer. A body follows the rules of the app's HTTP library, which is unmeasured
  for NZBGet and for SABnzbd's search. Prowlarr's `User-Agent` names the Alpine Linux of its Docker image.
- **`sabnzbd-news-5.2` offers ciphers wiredin does not implement**, as SABnzbd does,
  Camellia, ARIA and CCM ones among them. The handshake fails with a server that picks one.
- **`Android()` was measured in an emulator**, not on a phone. Of its TLS
  behaviour only its close_notify, its use of Nagle's algorithm and its record
  sizes are measured.
- **Safari's TLS behaviour beyond the hello is unmeasured.** It uses BoringSSL's
  stack.
- **Whether Safari opens an HTTP/2 connection for a WebSocket is unmeasured.** The preset
  uses one that is already open, and else a connection of its own.
- **Safari's WebSocket headers are exact up to the first redirect to the same origin.**
  After a second one over `ws://`, or one to another origin, Safari moves up to four names,
  which the preset does not. Over `wss://` a second redirect is unmeasured.
- **The browsers' presets take every `http://` and `ws://` server for one on another
  machine.** They send it no `Sec-Fetch` headers, Chrome no `sec-ch-ua`, and accept only
  gzip and deflate. A real Chrome or Firefox sends a server on `localhost` what it sends
  over TLS.
- **Parts of Safari's HTTP are a guess:** how it spells header names other than
  Accept, Authorization, Cache-Control and Content-Type, and when it slows its
  PINGs after HTTP_1_1_REQUIRED.
