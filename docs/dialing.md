# Dialing TLS connections

If you speak your own protocol, or want to bring your own HTTP library, take just the
TLS connection. For HTTP requests, [`httpc`](http.md) is simpler.

- [Dial](#dial)
- [What tls.Config still decides](#what-tlsconfig-still-decides)
- [Resume sessions](#resume-sessions)
- [WebSockets](#websockets)
- [Options](#options)
- [Split the ClientHello](#split-the-clienthello)
- [Verify another name](#verify-another-name)
- [Sessions shared out of band](#sessions-shared-out-of-band)
- [Authenticate inside the hello](#authenticate-inside-the-hello)
- [Try several profiles](#try-several-profiles)

## Dial

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome())
if err != nil {
	return err
}
defer conn.Close()
fmt.Println(conn.ConnectionState().NegotiatedProtocol) // h2
```

There are three ways in:

| Function | Use it when |
|---|---|
| `Dial(network, addr, config, profile, opts...)` | you just want a connection |
| `DialContext(ctx, ...)` | you want a deadline or to cancel |
| `UClient(conn, config, profile, opts...)` | you have a `net.Conn` already, such as one through a proxy |

`Dial` and `DialContext` take the server name from the address and complete the
handshake. `UClient` does neither, as `tls.Client`:

```go
tcp, err := net.Dial("tcp", "192.0.2.10:443")
if err != nil {
	return err
}
conn, err := wiredin.UClient(tcp, &tls.Config{ServerName: "example.com"}, wiredin.Firefox())
if err != nil {
	return err
}
if err := conn.HandshakeContext(ctx); err != nil {
	return err
}
```

You get a `*wiredin.UConn`. It is a `net.Conn` with the methods of `*tls.Conn`:
`Handshake`, `ConnectionState`, `CloseWrite`, `OCSPResponse`, `VerifyHostname` and
`NetConn`. It adds:

| Method | Returns |
|---|---|
| `ExportKeyingMaterial` | keying material (RFC 5705), which on `*tls.Conn` is on the state |
| `PeerApplicationSettings` | the server's ALPS settings, nil if it sent none |
| `HandshakeHellos` | the ClientHello and ServerHello, [while the handshake runs](#authenticate-inside-the-hello) |
| `Handoff` | the keys and the socket, [for another record layer](handoff.md) |

**The presets offer `h2`.** A server that supports it will then speak HTTP/2 on this
connection. If you only speak HTTP/1.1, use `WithALPN("http/1.1")`.

## What tls.Config still decides

The profile decides what the hello offers. `CipherSuites`, `CurvePreferences`,
`NextProtos`, `MinVersion` and `MaxVersion` are ignored.

These work as in `crypto/tls`: `ServerName`, `RootCAs`, `InsecureSkipVerify`,
`Certificates`, `GetClientCertificate`, `VerifyPeerCertificate`, `VerifyConnection`,
`ClientSessionCache`, `SessionTicketsDisabled`, `KeyLogWriter`,
`EncryptedClientHelloConfigList`, `EncryptedClientHelloRejectionVerify`,
`DynamicRecordSizingDisabled`, `Rand` and `Time`. `Renegotiation` counts under the zero
`Stack` only.

## Resume sessions

Set a session cache and use the same `Config` again:

```go
cfg := &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(64)}
conn, err := wiredin.Dial("tcp", "example.com:443", cfg, wiredin.Chrome())
```

The next connection offers the session, if the profile's client resumes at all
(`Stack.Resumption`). TLS 1.3 tickets arrive after the handshake, so read from the
first connection before you close it. Keep a cache to one profile: a server that sees
one client's ticket under another's hello can tell.

## WebSockets

`httpc` [opens WebSockets](http.md#websockets) as the profile's client does. To use a
WebSocket library instead, dial with HTTP/1.1 alone, as browsers do for one:

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome(),
	wiredin.WithALPN("http/1.1"))
```

Hand `conn` to the library through its custom dialer. The headers and frames are then
the library's.

## Options

Every way of dialing takes options, and `httpc` passes them on with `WithTLSOptions`:

| Option | What it does |
|---|---|
| `WithALPN(protos...)` | offers these protocols instead of the profile's; with none, no ALPN at all, as .NET once an origin refused h2 |
| `WithFragmentation(f)` | [splits the ClientHello](#split-the-clienthello) |
| `WithServerNameToVerify(name)` | [verifies the certificate for another name](#verify-another-name) than the SNI |
| `WithSkipTimeVerify()` | verifies the certificate as of its expiry date, for a client with a wrong clock |
| `WithSession(s)` | [offers this session](#sessions-shared-out-of-band), whatever the cache holds |
| `WithSessionID(f)` | [chooses the session ID](#authenticate-inside-the-hello) |
| `WithClientRandom(r)` | sends these 32 bytes as the hello's random; not with ECH |
| `WithServerSchemes(s...)` | lets the server sign with schemes the hello does not offer |

`QUICClient` refuses `WithFragmentation`, `WithSessionID`, `WithClientRandom` and
`WithServerSchemes`.

`WithALPN` needs a hello that offers ALPN. It also narrows Chrome's ALPS to the
protocols still offered.

## Split the ClientHello

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome(),
	wiredin.WithFragmentation(wiredin.Fragmentation{
		RecordSize:  64,
		SegmentSize: 16,
		Delay:       5 * time.Millisecond,
	}))
```

| Field | Meaning | Zero value |
|---|---|---|
| `RecordSize` | splits the hello into TLS records of at most this many bytes | one record |
| `SegmentSize` | splits the writes that carry it into writes of at most this many bytes | not split |
| `Delay` | waits this long between those writes | no wait |

Only the ClientHello is split, the second one after a HelloRetryRequest too. No
browser splits its hello into records this way, so this trades one fingerprint for
another.

## Verify another name

Send one name in SNI and check the certificate for another:

```go
conn, err := wiredin.Dial("tcp", "203.0.113.5:443",
	&tls.Config{ServerName: "front.example"}, wiredin.Chrome(),
	wiredin.WithServerNameToVerify("origin.example"))
```

With this option or `WithSkipTimeVerify`, the chain is checked after
`Config.VerifyPeerCertificate`, `ConnectionState.VerifiedChains` is empty, and a
failure is the `x509` error itself. Neither does anything under `InsecureSkipVerify`.

## Sessions shared out of band

`NewSession` makes a session from its parts, for a client and a server that agreed on
one beforehand:

```go
s, err := wiredin.NewSession(wiredin.SessionParams{
	Version:     tls.VersionTLS13,
	CipherSuite: tls.TLS_AES_128_GCM_SHA256,
	Ticket:      identity,
	Secret:      psk,
})
if err != nil {
	return err
}
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome(),
	wiredin.WithSession(s))
```

| Field | Meaning |
|---|---|
| `Ticket` | the TLS 1.2 ticket, or the TLS 1.3 PSK identity |
| `Version` | `tls.VersionTLS12` or `tls.VersionTLS13` |
| `CipherSuite` | a suite of that version |
| `Secret` | the TLS 1.2 master secret, or the TLS 1.3 PSK |
| `ExtMasterSecret` | TLS 1.2: the session used extended_master_secret |
| `CreatedAt` | zero is now |
| `UseBy` | TLS 1.3: when it expires; zero is a week after `CreatedAt` |
| `AgeAdd` | TLS 1.3: the server's ticket_age_add |

Such a session holds no certificates, so **resuming it checks none**. It is as
trustworthy as the way you shared the secret. The hello must be able to offer a
session: a `PreSharedKeyExtension`, or below TLS 1.3 a `SessionTicketExtension`. New
tickets go to `Config.ClientSessionCache`.

## Authenticate inside the hello

Some protocols hide a proof in fields that look random. REALITY uses the session ID.
`WithSessionID` calls your function once the rest of the hello is written:

```go
conn, err := wiredin.Dial("tcp", addr, cfg, wiredin.Chrome(),
	wiredin.WithSessionID(func(h wiredin.HelloInfo) ([]byte, error) {
		shared, err := h.ECDH(serverKey) // *ecdh.PublicKey, X25519
		if err != nil {
			return nil, err
		}
		mac := hmac.New(sha256.New, shared)
		mac.Write(h.Random)
		mac.Write(h.Raw)
		return mac.Sum(nil), nil // 32 bytes
	}),
	wiredin.WithServerSchemes(tls.Ed25519),
)
```

| `HelloInfo` | Meaning |
|---|---|
| `Random` | the hello's 32-byte random |
| `Raw` | the whole ClientHello message, with its session ID zeroed |
| `ECDH(peer)` | the shared secret of `peer` and the hello's X25519 key share; the private key stays in the connection |

It cannot be combined with resumption or ECH, whose binders cover the session ID. The
spec must not set `NoSessionID`.

`WithServerSchemes` is for the other half: REALITY's server signs with Ed25519, which
no browser offers, so wiredin refuses it unless you allow it. To check the server's
answer, `HandshakeHellos` gives you both hellos inside `Config.VerifyPeerCertificate`
and `Config.VerifyConnection`. Outside a handshake it returns nil.
[`conformance/reality`](../conformance/reality) runs all of this against Xray's server.

## Try several profiles

A `Roller` dials with each profile in turn until one completes a handshake, and
starts with the one that last worked for that address:

```go
r := wiredin.NewRoller(wiredin.Chrome(), wiredin.Firefox(), wiredin.Safari()).
	WithOptions(wiredin.WithALPN("http/1.1"))
conn, err := r.Dial(ctx, "tcp", "example.com:443", &tls.Config{})
```

Keep the `Roller`, since it holds the memory. A TCP connect that fails ends the dial
at once, because no profile can help with that.
