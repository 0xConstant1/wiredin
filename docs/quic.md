# QUIC

`QUICClient` runs the TLS side of a QUIC connection with a profile's hello. It is used
like `tls.QUICClient`, so it fits a QUIC implementation that drives `crypto/tls`.
wiredin has no QUIC transport and no HTTP/3 of its own.

- [Use it](#use-it)
- [Methods](#methods)
- [Resumption and 0-RTT](#resumption-and-0-rtt)
- [Your own QUIC hello](#your-own-quic-hello)

## Use it

```go
q, err := wiredin.QUICClient(&tls.QUICConfig{
	TLSConfig: &tls.Config{ServerName: "example.com"},
}, wiredin.ChromeQUIC())
if err != nil {
	return err
}
defer q.Close()

q.SetTransportParameters(params) // encoded by your QUIC implementation
if err := q.Start(ctx); err != nil {
	return err
}
for ev := q.NextEvent(); ev.Kind != tls.QUICNoEvent; ev = q.NextEvent() {
	switch ev.Kind {
	case tls.QUICWriteData:
		// send ev.Data in CRYPTO frames at ev.Level
	case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
		// install ev.Data as the secret of ev.Level, for ev.Suite
	case tls.QUICTransportParameters:
		// ev.Data holds the server's parameters
	case tls.QUICHandshakeDone:
		// connected
	}
}
```

When CRYPTO data arrives, pass it to `HandleData` and read the events again:

```go
if err := q.HandleData(tls.QUICEncryptionLevelInitial, data); err != nil {
	return err
}
```

The transport parameters are part of the fingerprint too. wiredin sends the bytes you
give it, so encode them as the client you copy does.

## Methods

| Method | Use |
|---|---|
| `SetTransportParameters(params)` | before `Start` |
| `Start(ctx)` | starts the handshake |
| `NextEvent()` | the next thing to do; `tls.QUICNoEvent` when there is none |
| `HandleData(level, data)` | CRYPTO data from the server |
| `StoreSession(s)` | keeps a session from a `tls.QUICStoreSession` event |
| `ConnectionState()` | as `tls.QUICConn` |
| `Close()` | ends it |

## Resumption and 0-RTT

Set `ClientSessionCache` in the TLS config, and the next connection to the server
offers the session. The hello offers 0-RTT when it has an `EarlyDataExtension`, as
`ChromeQUIC()` does, and the session allows it.

To store sessions yourself, set `EnableSessionEvents` in `tls.QUICConfig` and call
`StoreSession` with the state of the `tls.QUICStoreSession` event. Only states from
those events are taken, and a connection keeps the newest four until you store them.

## Your own QUIC hello

[Write a spec](client-hello.md) as for TCP, with these differences:

- `SupportedVersionsExtension` offers TLS 1.3 and nothing else;
- it has a `QUICTransportParametersExtension`, placed where the client puts it;
- it has no `RecordSizeLimitExtension`, which QUIC does not use;
- an `EarlyDataExtension` offers 0-RTT on resumption.

To copy a client's, capture it with
[`hellocap -quic`](client-hello.md#capture-a-client), which decrypts the first packet.

Of the [options](dialing.md#options), `QUICClient` takes `WithALPN`, `WithSession`,
`WithServerNameToVerify` and `WithSkipTimeVerify`.
