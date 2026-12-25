# Encrypted Client Hello

ECH hides the real server name inside an encrypted hello. Browsers send a random one,
GREASE ECH, when the server has no ECH, so that the real one does not stand out.
wiredin does both.

- [Send GREASE ECH](#send-grease-ech)
- [Send real ECH](#send-real-ech)
- [When the server rejects it](#when-the-server-rejects-it)
- [What goes on the wire](#what-goes-on-the-wire)

## Send GREASE ECH

`Chrome()`, `Edge()`, `Firefox()` and `ChromeQUIC()` already do. In your own hello,
add the extension with the values the client you copy uses. These are Chrome's:

```go
ech := &wiredin.GREASEECHExtension{
	CipherSuites:   []wiredin.HPKESymmetricCipherSuite{{KDF: 1, AEAD: 1}},
	PayloadLengths: []uint16{128, 160, 192, 224},
}
```

| Field | Meaning |
|---|---|
| `CipherSuites` | the HPKE suites to pick from. `KDF` 1, 2, 3 is HKDF with SHA-256, SHA-384, SHA-512. `AEAD` 1, 2, 3 is AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| `PayloadLengths` | the lengths to pick from, before the 16-byte tag |

Each connection picks one of each, with a random config ID, key and payload. Both
fields need at least one entry.

## Send real ECH

Give the server's ECH config list to `tls.Config`. The same extension then carries the
real thing:

```go
cfg := &tls.Config{
	ServerName:                     "secret.example",
	EncryptedClientHelloConfigList: configList, // from the server's HTTPS DNS record
}
conn, err := wiredin.Dial("tcp", "secret.example:443", cfg, wiredin.Chrome())
if err != nil {
	return err
}
fmt.Println(conn.ConnectionState().ECHAccepted)
```

The config list is the `ech` parameter of the server's HTTPS record in DNS, base64
decoded. wiredin does not look it up. The profile's hello must have a
`GREASEECHExtension`, or dialing fails.

With `httpc`, pass the config with `WithTLSConfig`. It then applies to every server
that client talks to, so use a client per server.

## When the server rejects it

As in `crypto/tls`, the error is a `*tls.ECHRejectionError`, and it may carry a newer
config to try again with:

```go
conn, err := wiredin.Dial("tcp", "secret.example:443", cfg, p)
var rejected *tls.ECHRejectionError
if errors.As(err, &rejected) && len(rejected.RetryConfigList) > 0 {
	cfg.EncryptedClientHelloConfigList = rejected.RetryConfigList
	conn, err = wiredin.Dial("tcp", "secret.example:443", cfg, p)
}
```

`Config.EncryptedClientHelloRejectionVerify` is called to check the outer
certificate, as in `crypto/tls`.

## What goes on the wire

Both hellos keep the spec's shape the way BoringSSL builds them:

- the outer one carries the config's public name and no `pre_shared_key`;
- the inner one drops the extensions only TLS 1.2 uses, and names most of the rest
  from the outer one instead of repeating them.

`WithSessionID` and `WithClientRandom` cannot be combined with real ECH.
