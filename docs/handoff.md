# Handing off the record layer

After the handshake you can take the keys and the socket away from wiredin and
encrypt records yourself, for example in the kernel (kTLS) or in a splice between two
sockets.

- [Take over a connection](#take-over-a-connection)
- [What you get](#what-you-get)
- [What to do with it](#what-to-do-with-it)

## Take over a connection

```go
conn, err := wiredin.Dial("tcp", "example.com:443", &tls.Config{}, wiredin.Chrome())
if err != nil {
	return err
}
h, err := conn.Handoff()
if err != nil {
	return err // not TLS 1.3, or a write is still buffered
}
defer h.Conn.Close() // the socket is yours now

writeKey, writeIV, err := wiredin.TrafficKeys(h.CipherSuite, h.WriteSecret)
if err != nil {
	return err
}
readKey, readIV, err := wiredin.TrafficKeys(h.CipherSuite, h.ReadSecret)
```

`Handoff` needs a completed TLS 1.3 handshake. Afterwards `Read`, `Write` and `Close`
on the old connection return `wiredin.ErrHandedOff`, and the socket stays open.

## What you get

| `Handoff` field | Meaning |
|---|---|
| `Version`, `CipherSuite` | what was negotiated |
| `ReadSecret`, `WriteSecret` | the current traffic secrets, for `TrafficKeys` |
| `ReadSeq`, `WriteSeq` | the sequence numbers of the next records |
| `Buffered` | decrypted data nobody read yet |
| `Unread` | bytes read from the socket and not decrypted yet |
| `PendingHandshake` | a handshake message that arrived in part |
| `WritePadding` | zero bytes to add to each record |
| `MaxWritePayload` | the most content a record may carry |
| `FullRecords` | fill records from the first write on; else start with small ones, as Go |
| `CloseAlerts` | the warning alerts to send on close, in order |
| `Conn` | the socket |

## What to do with it

1. Give the reader `Buffered` first. Then decrypt `Unread`, and only then read from
   `Conn`.
2. Number your records from `ReadSeq` and `WriteSeq`.
3. Keep to `WritePadding`, `MaxWritePayload` and `FullRecords`, so that records look
   the way the profile's client writes them. `MaxWritePayload` already leaves room for
   the padding and keeps to the server's record_size_limit.
4. Handle the server's later messages: session tickets, which you can ignore, and
   KeyUpdate, which changes the keys. `PendingHandshake` is the start of one.
5. On close, send each alert in `CloseAlerts`. It is empty for a client that sends
   none. Leave out user_canceled (90) once the server has sent close_notify.
