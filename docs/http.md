# Sending HTTP requests

Package `httpc` sends HTTP/1.1 and HTTP/2 requests the way a profile's client
does. This guide covers using it. To change how a client speaks HTTP, see [Build
your own HTTP behaviour](http-stack.md).

- [With net/http](#with-nethttp)
- [With ordered headers](#with-ordered-headers)
- [Headers](#headers)
- [Request bodies](#request-bodies)
- [Responses](#responses)
- [WebSockets](#websockets)
- [Other upgrades](#other-upgrades)
- [Client options](#client-options)
- [Proxies](#proxies)
- [Choosing the address](#choosing-the-address)
- [Timeouts and cancellation](#timeouts-and-cancellation)
- [Errors](#errors)
- [Retries](#retries)
- [Connections and closing](#connections-and-closing)
- [What it does not do](#what-it-does-not-do)

## With net/http

`RoundTripper` plugs a client into the standard library. You keep `http.Client`'s
redirects, cookies and timeouts:

```go
c, err := httpc.New(wiredin.Chrome())
if err != nil {
	return err
}
defer c.Close()

web := &http.Client{Transport: c.RoundTripper()}
resp, err := web.Get("https://example.com/")
if err != nil {
	return err
}
defer resp.Body.Close()
```

Make one `Client` per profile and reuse it. It holds that profile's connections
and TLS sessions, and it is safe for concurrent use.

`http.Header` is a map, so it has no order. The profile's own headers go where its
client puts them, and the rest go out sorted by name. If the order or the case of
your headers matters, use `Do`.

How an `*http.Request` is translated:

| Field | What happens |
|---|---|
| `Header` | keys the profile's templates name go in that order, then the rest by name; `Host`, `Content-Length`, `Transfer-Encoding` and `Trailer` are ignored, as in `net/http` |
| `Host` | sent when it differs from the URL's host |
| `Body`, `GetBody` | the body goes out once; a resend, or a 307 or 308 redirect, needs `GetBody` |
| `ContentLength` | above 0 is the length; 0 with a body is unknown, so it is sent chunked over HTTP/1.1 |
| `Close` | adds `Connection: close` over HTTP/1; HTTP/2 connections stay pooled |
| `Trailer` | request trailers fail |

`http.Transport`'s settings, such as `MaxIdleConnsPerHost`, have no counterpart
here because the profile decides them. `http.ProxyFromEnvironment` is not
consulted, and `httptrace` hooks do not fire.

## With ordered headers

`Do` keeps your headers in the order and the case you give them:

```go
req, err := httpc.NewRequest("GET", "https://example.com/api", []httpc.Field{
	{Name: "X-Api-Key", Value: "secret"},
	{Name: "Accept", Value: "application/json"},
}, nil)
if err != nil {
	return err
}
resp, err := c.Do(ctx, req)
if err != nil {
	return err
}
defer resp.Body.Close()
fmt.Println(resp.StatusCode, resp.Proto)
```

`NewRequest` is a shorthand. A `Request` is a plain struct:

| Field | Meaning |
|---|---|
| `Method` | `GET`, `POST`, ... |
| `URL` | `http` or `https`, with a host; the fragment is not sent |
| `Header` | a `[]Field`, each a `Name` and a `Value` |
| `Body` | a `BodyFunc` that opens the body; nil sends none |
| `ContentLength` | the body's length, 0 without a body, -1 when unknown |
| `Proxy` | a proxy for this request; nil uses `WithProxy`'s |
| `Addrs` | the only addresses a new direct connection may use |

`Do` does not follow redirects and keeps no cookies.

## Headers

### The profile adds its client's headers

You leave out `User-Agent`, `Accept-Encoding`, `sec-ch-ua` and whatever else the
client writes by itself. Your headers go where its library would put a header the
app added.

### Replace one

Send your own value. It takes the place of the profile's, for most clients at the
same position:

```go
req, err := httpc.NewRequest("GET", "https://example.com/", []httpc.Field{
	{Name: "User-Agent", Value: "my-app/1.0"},
	{Name: "Accept-Language", Value: "de-DE,de;q=0.9"},
}, nil)
```

A few clients never let the app win. urllib always sends `Connection: close`, and
OkHttp always writes its own `Content-Length`. .NET adds the encodings your
`Accept-Encoding` lacks. The presets do the same.

### Remove one

Take it out of the profile's templates. HTTP/1 and HTTP/2 have one each, and some
clients have another for requests with a body:

```go
p := wiredin.Chrome()
drop := func(t wiredin.HeaderTemplate) wiredin.HeaderTemplate {
	return slices.DeleteFunc(t, func(f wiredin.TemplateField) bool {
		return strings.EqualFold(f.Name, "sec-ch-ua-platform")
	})
}
p.HTTP.H1.Headers = drop(p.HTTP.H1.Headers)
p.HTTP.H1.BodyHeaders = drop(p.HTTP.H1.BodyHeaders)
p.HTTP.H2.Headers = drop(p.HTTP.H2.Headers)
p.HTTP.H2.BodyHeaders = drop(p.HTTP.H2.BodyHeaders)
c, err := httpc.New(p)
```

### Open a page as the address bar does

The browser presets send a `fetch()`. For a navigation, with
`Sec-Fetch-Mode: navigate` and its own `Accept`, take the `-nav` stack:

```go
p := wiredin.Firefox()
p.HTTP, _ = wiredin.HTTPStackByName("firefox-nav")
c, err := httpc.New(p)
```

[Presets](presets.md#http-stacks-by-name) lists the names.

### Host and framing

- A `Host` field sets the `Host` line over HTTP/1 and `:authority` over HTTP/2.
- Leave `Content-Length` and `Transfer-Encoding` out. If you send one it must agree
  with `ContentLength`, or the request fails.
- HTTP/2 lowercases names and drops the fields it bans, such as `Connection`.

## Request bodies

Pass the bytes to `NewRequest` when you have them:

```go
req, err := httpc.NewRequest("POST", "https://example.com/api", []httpc.Field{
	{Name: "Content-Type", Value: "application/json"},
}, []byte(`{"name":"wiredin"}`))
```

That uses `BytesBody`, which you can also set yourself. For anything else, give `Body`
a function that opens it. It is called once per
attempt, so a retry reads the body from the start:

```go
info, err := os.Stat("backup.tar")
if err != nil {
	return err
}
req := &httpc.Request{
	Method:        "PUT",
	URL:           target, // *url.URL
	Body:          func() (io.ReadCloser, error) { return os.Open("backup.tar") },
	ContentLength: info.Size(),
}
```

A stream you can read only once says so on the second call. The request then fails
with its first error instead of being sent twice:

```go
used := false
req.ContentLength = -1 // unknown, so HTTP/1.1 sends it chunked
req.Body = func() (io.ReadCloser, error) {
	if used {
		return nil, httpc.ErrBodyNotReplayable
	}
	used = true
	return io.NopCloser(stream), nil
}
```

HTTP/1.0 (`openssl-3.5`) cannot send a body of unknown length.

A request with `Expect: 100-continue` waits for the server as the profile's client
does. curl's stack adds the header by itself to large bodies.

## Responses

| Field | Meaning |
|---|---|
| `StatusCode`, `Reason` | the reason phrase is empty over HTTP/2 |
| `Proto` | `ProtoHTTP10`, `ProtoHTTP11` or `ProtoH2` |
| `Header` | in wire order and case |
| `Body` | read it to the end or close it |
| `Trailer` | filled once `Body` returns `io.EOF` |
| `TLS` | the connection's state; nil over plain `http` |
| `Uncompressed` | [`WithDecompression`](#compressed-bodies) decodes `Body` |

### Compressed bodies

Most presets ask for compressed responses, as their clients do. Bodies still arrive
as the server sent them, unless you turn on decoding:

```go
c, err := httpc.New(wiredin.Chrome(), httpc.WithDecompression())
```

It decodes gzip, deflate, br and zstd, also when a server stacks them. It changes
nothing that is sent, and `Accept-Encoding` stays the client's own.

| Response | With `WithDecompression` |
|---|---|
| in codings it knows | decoded as you read; `Uncompressed` is true, and `Content-Encoding` and `Content-Length` are gone from `Header` |
| in any other coding | as sent; `Uncompressed` is false |
| part of a body (206) | as sent, since a part cannot be decoded alone |
| damaged or cut short | reading it fails with a `*RequestError` in `PhaseRead` |

It works through `RoundTripper` too, and what the server flushes can be read at once,
so event streams work.

A small response can decode to gigabytes. With a server you do not trust, limit what
you read:

```go
data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // at most 10 MiB
```

## WebSockets

`DialWebSocket` opens a WebSocket as the profile's client does:

```go
req, err := httpc.NewRequest("GET", "wss://example.com/chat", []httpc.Field{
	{Name: "Cookie", Value: "session=abc"},
	{Name: "Sec-WebSocket-Protocol", Value: "chat.v2, chat.v1"},
}, nil)
if err != nil {
	return err
}
ws, err := c.DialWebSocket(ctx, req)
if err != nil {
	return err
}
defer ws.CloseNow()
fmt.Println(ws.Subprotocol()) // the one the server chose

if err := ws.Write(ctx, httpc.MessageText, []byte("hello")); err != nil {
	return err
}
for {
	typ, msg, err := ws.Read(ctx)
	if err != nil {
		return err
	}
	fmt.Println(typ == httpc.MessageText, len(msg))
}
```

The URL is `ws` or `wss`. `ctx` bounds the opening alone, and each call after it takes
one of its own. Proxies, pinned addresses and TLS options work as for requests.

What the profile decides:

| | |
|---|---|
| the hello | the browsers and OkHttp offer `http/1.1` alone, .NET and curl no protocol |
| the headers | their order, and whether compression is offered |
| how many open at once | the browsers open one at a time to a host, so the next waits for the server's answer |
| the connection | one of its own, or a stream of an HTTP/2 connection for the browsers where the server allows it (RFC 8441) |
| the frames | where Chrome cuts a long message, what is compressed, what shares a TLS record |
| the close | how long the client waits for the server, and what it says to one that breaks the protocol |

urllib and the plain OpenSSL program have no WebSocket client, so
`DialWebSocket` fails with their profiles.

### Its headers

The client writes `Upgrade`, `Connection`, `Sec-WebSocket-Key` and
`Sec-WebSocket-Version`, and refuses a request that has them. You can send:

| Header | What happens |
|---|---|
| `Origin` | replaces the browsers' own, which is the origin of the URL; send your page's when they differ |
| `Sec-Fetch-Site` | replaces Firefox's and Safari's `same-origin`, which goes with that |
| `Sec-WebSocket-Protocol` | offers subprotocols |
| `Sec-WebSocket-Extensions` | replaces the client's offer; `permessage-deflate` is the only one supported, and an empty value offers nothing |
| anything else, such as `Cookie` | goes where the client puts it |

### Redirects

Safari's profile follows up to 20 redirects of the opening request, as Safari follows
them. It takes a relative `Location` or a `ws://` or `wss://` one, and not `http://` or
`https://`. The other profiles follow none. A redirect that is not followed comes back in
the `*WebSocketRefusedError`, with its `Response`.

What a redirected request keeps of your headers depends on where it goes:

| Redirect to | `Origin`, `Authorization` | `Cookie` |
|---|---|---|
| the same scheme, host and port | kept | kept |
| another port, or from `ws` to `wss` | dropped | kept |
| another host, or from `wss` to `ws` | dropped | dropped |

### Messages

- `Read` returns whole messages, decompressed. `Write` sends one message.
- All methods can be called at once from several goroutines.
- **Keep reading.** Pings and the server's Close are answered while nothing waits for
  `Read`. One unread message holds up all that comes after it.
- **There is no size limit by default.** A small compressed message can grow to
  gigabytes, so set one for a server you do not trust:

```go
ws.SetReadLimit(1 << 20) // 1 MiB, decompressed
```

- `Ping` sends a Ping. A page in a browser cannot do that.

### Closing

```go
err := ws.Close(ctx, httpc.CloseNormal, "done")
```

`Close` sends a Close and waits for the server's, for as long as the client does or
until `ctx` ends. It returns nil once both were sent. Messages you have not read are
dropped. `CloseNow` just ends the connection.

When the server closes first, `Read` returns a `*httpc.CloseError`:

```go
_, _, err := ws.Read(ctx)
var ce *httpc.CloseError
if errors.As(err, &ce) {
	fmt.Println(ce.Code, ce.Reason) // 1001, going away
}
```

Chrome and Firefox take nearly any code, so with their profiles `ce.Code` can be one that
RFC 6455 does not allow, such as 2000.

A browser has answered by then. .NET, OkHttp and curl leave the answer to the app, so
with their profiles call `Close`.

### When it fails

| Error | Meaning |
|---|---|
| `*WebSocketRefusedError`, in a `*RequestError` | the server's answer opened no WebSocket; it has the `Reason` and the `Response`, with up to 64 KiB of its body |
| `*CloseError` | the server closed |
| `*WebSocketFaultError` | the server broke the protocol |
| `ErrMessageTooBig` | a message was above `SetReadLimit`'s |
| `ErrWebSocketClosed` | you closed it |

A `Read` given up leaves the WebSocket open. A `Write` given up halfway ends it.

### What differs from the real clients

- A failed WebSocket is never opened again. That is up to your app.
- Compressed messages hold other octets than the client's, as the compressor is not
  zlib. Against Chrome's they were often the same length or an octet shorter. A long,
  repetitive message took Firefox 404 octets and wiredin 162. So a message that only just
  shrinks may go out compressed where Safari sends it as it is, or the other way round.
- Chrome ends a compressed text message at its first bad UTF-8 too. wiredin finds it once
  the message is whole.
- libcurl answered only the last of several Pings that came together. The `curl-8.23`
  preset answers each.
- Chrome cuts long messages elsewhere when it is busy.
- Browsers queue by the server's address, wiredin by its name. Two names of one server
  open at once.
- wiredin always checks the server's handshake. .NET and curl let some mistakes in it
  pass.
- Firefox leaves an HTTP/2 stream open whose handshake it did not like. wiredin
  resets it.

## Other upgrades

A request with `Connection: Upgrade` and an `Upgrade` header goes over HTTP/1.1. When
the server answers 101, the body is the connection, and you can write to it:

```go
req, err := httpc.NewRequest("GET", "https://example.com/", []httpc.Field{
	{Name: "Connection", Value: "Upgrade"},
	{Name: "Upgrade", Value: "my-protocol"},
}, nil)
if err != nil {
	return err
}
resp, err := c.Do(ctx, req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode == http.StatusSwitchingProtocols {
	rw := resp.Body.(io.ReadWriteCloser)
	fmt.Fprint(rw, "first bytes of my-protocol")
}
```

From then on the connection is yours until you close it, whatever becomes of `ctx`.
It works through `RoundTripper` too. To speak WebSocket with a library of your own,
send its headers this way.

## Client options

`httpc.New(profile, options...)` takes:

| Option | What it sets | Default |
|---|---|---|
| `WithTLSConfig(c)` | roots, client certificates, `InsecureSkipVerify` and the rest of a `tls.Config`, for the server and for an `https` proxy; `ServerName` and `ClientSessionCache` are set per connection | the system's roots |
| `WithTLSOptions(opts...)` | [connection options](dialing.md#options), such as `WithFragmentation`, for every connection | none |
| `WithProxy(u)` | the proxy of requests that name none | direct |
| `WithDialer(d)` | how TCP connections are opened | a `net.Dialer` with the profile's keep-alive |
| `WithDialTimeout(d)` | the limit on each TCP connect; 0 sets none | 30 s |
| `WithSessionCache(c)` | where TLS sessions are kept, for example to share or save them | a cache of the client's own |
| `WithDecompression()` | decodes [compressed bodies](#compressed-bodies) | off |

A test server with its own CA:

```go
roots := x509.NewCertPool()
roots.AppendCertsFromPEM(caPEM)
c, err := httpc.New(wiredin.Chrome(), httpc.WithTLSConfig(&tls.Config{RootCAs: roots}))
```

`WithSessionCache` does not make a client resume. The profile's
`Stack.Resumption` decides that.

A dialer is anything with `DialContext`. With your own, the profile's TCP
keep-alive is yours to set. This one binds to one local address:

```go
d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10")}}
c, err := httpc.New(wiredin.Chrome(), httpc.WithDialer(d))
```

## Proxies

```go
proxy, err := url.Parse("socks5h://user:pass@127.0.0.1:1080")
if err != nil {
	return err
}
c, err := httpc.New(wiredin.Chrome(), httpc.WithProxy(proxy))
```

| Scheme | How |
|---|---|
| `http` | `CONNECT` over TCP |
| `https` | `CONNECT` over TLS, with the profile's hello minus ALPN |
| `socks5`, `socks5h` | SOCKS5; the proxy resolves the name under both |

The user and password come from the URL. `Request.Proxy` sets a proxy for one
request, and connections through different proxies are never shared. To use the
environment's proxy, pass it yourself:

```go
probe, err := http.NewRequest("GET", "https://example.com/", nil)
if err != nil {
	return err
}
proxy, err := http.ProxyFromEnvironment(probe) // nil when none is set
if err != nil {
	return err
}
c, err := httpc.New(wiredin.Chrome(), httpc.WithProxy(proxy))
```

## Choosing the address

`Request.Addrs` pins the IP addresses a new connection may use. The hello, the
certificate check and `Host` still use the URL's name:

```go
req.Addrs = []netip.Addr{netip.MustParseAddr("192.0.2.10")}
```

Pinned addresses cannot be combined with a proxy.

## Timeouts and cancellation

The request's context bounds everything, from the dial to the last byte of the
body:

```go
ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
defer cancel()
resp, err := c.Do(ctx, req)
```

`WithDialTimeout` bounds each TCP connect on its own.

## Errors

Every error from `Do` and from reading the body is a `*httpc.RequestError`. It says
which step failed, and `errors.Is` and `errors.As` reach the cause:

```go
resp, err := c.Do(ctx, req)
var re *httpc.RequestError
switch {
case err == nil:
	defer resp.Body.Close()
case errors.Is(err, context.DeadlineExceeded):
	fmt.Println("too slow")
case errors.As(err, &re) && re.Phase == httpc.PhaseTLS:
	fmt.Println("the TLS handshake failed:", re.Err)
default:
	fmt.Println(err)
}
```

| `RequestError` field | Meaning |
|---|---|
| `Phase` | the step that failed, below |
| `Proto` | the protocol, 0 before it is known |
| `Reused` | the connection had carried an earlier request |
| `Err` | the cause |

| Phase | Step |
|---|---|
| 0 | before any connection: an invalid request, a body that would not open, a closed client |
| `PhaseDial` | the TCP connect, to the server or the proxy |
| `PhaseProxy` | the proxy's TLS, `CONNECT` or SOCKS5 |
| `PhaseTLS` | the TLS handshake with the server |
| `PhaseWrite` | sending the request |
| `PhaseRead` | waiting for the response and reading it, its body included |

Causes you can test for:

| Cause | Meaning |
|---|---|
| `ErrConnClosed` | the connection failed before any response byte, so the server never answered |
| `ErrClosed` | the client was closed |
| `ErrBodyClosed` | the body was read after `Close` |
| `ErrBodyNotReplayable` | a resend needed a body that can be read only once |
| `*StreamError` | an HTTP/2 stream reset: `StreamID`, `Code`, and `Remote` when the server sent it |
| `*GoAwayError` | the server's GOAWAY: `LastStreamID`, `Code`, `Debug` |
| `*ConnError` | the server broke an HTTP/2 rule: `Cause`, `Code`, `Reason` |
| `*ProxyError` | the proxy refused the tunnel: `StatusCode`, 407 when it wants credentials, and `Status`, its reason phrase |

The HTTP/2 codes are constants named after RFC 9113's, such as
`httpc.ErrCodeRefusedStream`. Through `http.Client` the error is
wrapped in a `*url.Error`, which `errors.Is` and `errors.As` see through.

## Retries

`httpc` resends a failed request when the profile's client would, on a new
connection where that client does. Two things follow:

- **A `POST` can be sent twice**, for a client that resends those. Give it a body
  that opens only once, as [above](#request-bodies), to rule that out.
- **A server that refuses an HTTP/2 stream does not fail the request.** The server
  did not process it, so the request goes out again.

A resend needs a live context and a body that opens again. To turn off the resends
after a failure, clear the policy:

```go
p := wiredin.Chrome()
p.HTTP.Conn.Retry = wiredin.RetryPolicy{}
```

Refused streams are still resent up to 5 times.
[RetryPolicy](http-stack.md#retries) has every field.

## Connections and closing

- `CloseIdle()` closes the connections no request is using. Through `net/http`,
  `http.Client.CloseIdleConnections` does the same.
- `Close()` closes every connection, those in use included, and waits for them.
  Later requests fail with `ErrClosed`. A WebSocket or an upgrade on a connection of its
  own stays open until you close it.

How long an idle connection stays open, and what is sent when it closes, are the
profile's.

## What it does not do

- **HTTP/3.** For TLS over QUIC see [QUIC](quic.md).
- **Caching, redirects and cookies.** `http.Client` adds the last two.
