# Build your own TLS behaviour

Two clients can send the same hello and still differ in what they do next: which
alert they send, how they pack records, whether they say goodbye. `Profile.Stack`
holds that. The zero `Stack` behaves like Go.

- [Pick a built-in](#pick-a-built-in)
- [Change one](#change-one)
- [Write your own](#write-your-own)
- [Handshake](#handshake)
- [How the handshake is written](#how-the-handshake-is-written)
- [Certificates](#certificates)
- [Records](#records)
- [Sessions](#sessions)
- [Renegotiation](#renegotiation)
- [Alerts](#alerts)
- [Closing](#closing)
- [The built-ins compared](#the-built-ins-compared)

## Pick a built-in

Choose the library your client is built on:

```go
p := wiredin.Profile{Name: "my-java-app", Spec: mySpec, Stack: wiredin.SunJSSE25()}
```

| Function | Library | Clients |
|---|---|---|
| `OpenSSL3()` | OpenSSL 3 | Python, curl, most programs on Linux |
| `SunJSSE25()` | the JDK 25's TLS, with OkHttp's name check | OkHttp on Java |
| `BoringSSL()` | BoringSSL as Chrome uses it | Chrome, Edge |
| `NSS()` | NSS | Firefox |

.NET, Android's Conscrypt, urllib, curl and NZBGet have stacks of their own, which come with their
[presets](presets.md):

```go
dotnet, err := wiredin.Preset("dotnet-10")
if err != nil {
	return err
}
p := wiredin.Profile{Name: "my-dotnet-app", Spec: mySpec, Stack: dotnet.Stack}
```

## Change one

A `Stack` is a plain struct. Start from the library and change what the program does
differently:

```go
s := wiredin.OpenSSL3()
s.NoCloseNotify = false            // this program does send close_notify
s.Resumption = wiredin.ResumeNever // and makes a new context per connection
```

## Write your own

Name only what differs from Go. This client is an invented one that refuses small DHE
primes with an alert of its own, pads its TLS 1.3 records and resumes per port:

```go
stack := wiredin.Stack{
	Alerts: wiredin.AlertMap{
		wiredin.FailureDHEPrimeTooSmall: 71, // insufficient_security
		wiredin.FailureUnknownCA:        48, // unknown_ca
	},
	DHEMinBits:   3072,
	TLS13Padding: 32,
	Resumption:   wiredin.ResumePerHostPort,
	FullRecords:  true,
}
```

To copy a real client, run it against servers that misbehave in each way and look at
what it answers. The [conformance lab](../conformance/README.md) does this: it has a
probe for each field below, records what the client sends, and diffs your profile
against it.

## Handshake

| Field | Meaning | Zero value |
|---|---|---|
| `HelloRecordVersion` | the version in the records sent before the server picks one | TLS 1.0, as Go, browsers and OpenSSL |
| `SNI` | `SNIAlways`, or `SNIRequiresDot` for names with a dot only, so `localhost` gets none | always, except for IP addresses |
| `DHEMinBits`, `DHEMaxBits` | the sizes of a server's DHE prime the client takes | 2048 and 10000 |
| `HRRCookieAfter` | the ID of the extension the cookie follows in the second hello after a HelloRetryRequest; a `CookieExtension` in the spec wins | Go's place |
| `FalseStart` | sends data before the server's Finished in a full TLS 1.2 handshake, with ALPN and an ECDHE AEAD suite (RFC 7918) | off |

## How the handshake is written

`Writes` is a `WriteShaping`, how handshake records are grouped into socket writes.
An observer sees that in the packets. "CCS" is the ChangeCipherSpec record, which TLS
1.3 sends only for compatibility.

| Field | Meaning |
|---|---|
| `HRRCCS` | the CCS after a HelloRetryRequest: `HRRCCSAlone` (zero) in its own write, `HRRCCSWithHello` in the second hello's, or `HRRCCSBeforeFinished` only later |
| `CCSApart` | the TLS 1.3 CCS, and that of a resumed TLS 1.2 handshake, gets its own write |
| `KeyExchangeApart` | the TLS 1.2 ClientKeyExchange goes in a write before CCS and Finished |
| `LateCCS` | holds the TLS 1.3 CCS until the client's second flight (BoringSSL, NSS) |
| `LateClientKeys` | holds the CCS and the client's handshake keys until then, so earlier alerts go in the clear (OpenSSL) |

## Certificates

| Field | Meaning | Zero value |
|---|---|---|
| `LateVerify` | which checks wait for the end of the handshake, below | none |
| `RejectBrainpoolChain` | fails without an alert when any certificate has a brainpool key (Chrome) | accepts them |

| `LateVerify` | Behaviour |
|---|---|
| `LateVerifyNone` (zero) | everything is checked in the handshake |
| `LateVerifyAll` | the chain, the name and your callbacks are checked after it; a failure sends nothing (.NET on Linux) |
| `LateVerifyName` | the chain in the handshake, the name after it; a failure sends what `Close` sends (OkHttp on the JDK) |

A late check never lets a bad certificate through. `Handshake` returns the error and
the connection is unusable. The server just sees a handshake that completed. Any late
check turns `FalseStart` off.

## Records

| Field | Meaning | Zero value |
|---|---|---|
| `TLS13Padding` | zero bytes added to every TLS 1.3 record, 0 to 255 (the JDK adds 16) | none |
| `FullRecords` | full records from the first write | small ones for the first 128 KiB, as Go |
| `Nagle` | leaves Nagle's algorithm on, so a write waits for the one before to be acknowledged (JDK) | off, as Go |

## Sessions

| Field | Meaning | Zero value |
|---|---|---|
| `Resumption` | `ResumePerHost` keys sessions by server name, `ResumePerHostPort` by name and port, `ResumeNever` offers none | per host, as Go |
| `TicketLifetime` | drops a TLS 1.2 ticket whose lifetime is 0 or above seven days (JDK) | keeps them |
| `NoTicketWithPSK` | leaves `session_ticket` out of a hello that offers a TLS 1.3 session (Firefox) | keeps it |

A client only resumes with a session cache, in `tls.Config.ClientSessionCache`.
`httpc` brings its own.

## Renegotiation

| `Renegotiation` | When the server asks |
|---|---|
| `RenegGo` (zero) | follows `Config.Renegotiation`, sending the same hello again |
| `RenegOpenSSL` | a TLS 1.2-only hello that offers the live session |
| `RenegSunJSSE` | the first hello, offering the live session |
| `RenegBoringSSL` | the first hello reshuffled, without session, ALPN or ALPS |
| `RenegNSS` | the first hello without session, ALPN, certificate compression or key shares |

Every mode but `RenegGo` accepts any secure renegotiation (RFC 5746), as those
clients do, and does not look at `Config.Renegotiation`.

| Field | Data that arrives while the renegotiation starts |
|---|---|
| neither (zero) | fails the connection, as Go |
| `RenegAppData` | is kept for `Read` |
| `RenegAppDataAbort` | is kept, and the renegotiation is then given up with unexpected_message (.NET) |

## Alerts

`Alerts` is an `AlertMap` from a kind of failure to the number of the alert to send.
A kind you leave out keeps Go's.

| Kind | When |
|---|---|
| `FailureDHEPrimeTooSmall` | the server's DHE prime is below `DHEMinBits` |
| `FailureDHEPrimeTooLarge` | it is above `DHEMaxBits` |
| `FailureHandshakeEOF` | the server closed the connection mid-handshake |
| `FailureKeyExchangeSignature` | a TLS 1.2 key exchange has a bad signature |
| `FailureUnofferedSuite` | the server chose a cipher suite you did not offer |
| `FailureCloseNotifyInHandshake` | the server sent close_notify mid-handshake; left out it sends nothing, and 0 answers with close_notify |
| `FailureUnknownCA` | the chain leads to no trusted root, whatever else is wrong with it |
| `FailureCertificateExpired` | a trusted certificate for the right name has expired |

The alerts used most here are 0 close_notify, 40 handshake_failure, 45
certificate_expired, 46 certificate_unknown, 47 illegal_parameter, 48 unknown_ca, 50
decode_error, 51 decrypt_error and 71 insufficient_security.

## Closing

| Field | `Close` sends | Zero value |
|---|---|---|
| `NoCloseNotify` | nothing, just closes the socket (OpenSSL programs, Chrome) | close_notify |
| `AwaitCloseNotify` | close_notify, then keeps the socket open in the background until the server's close_notify arrives or this much time passes (NZBGet) | closes the socket at once |
| `CloseUserCanceled` | user_canceled before close_notify, under TLS 1.3 and when a first handshake timed out or still runs (JDK) | close_notify alone |

## The built-ins compared

An empty cell is the zero value.

| Field | `OpenSSL3` | `SunJSSE25` | `BoringSSL` | `NSS` |
|---|---|---|---|---|
| `Renegotiation` | `RenegOpenSSL` | `RenegSunJSSE` | `RenegBoringSSL` | `RenegNSS` |
| `HRRCookieAfter` | 51 key_share | 43 supported_versions | | 13 signature_algorithms |
| `DHEMinBits`, `DHEMaxBits` | 2048, 10000 | 1024, 8192 | | |
| `SNI` | | `SNIRequiresDot` | | |
| `HelloRecordVersion` | | TLS 1.2 | | |
| `Writes.HRRCCS` | `HRRCCSWithHello` | `HRRCCSBeforeFinished` | `HRRCCSWithHello` | `HRRCCSWithHello` |
| `Writes`, the rest | `LateClientKeys` | `CCSApart`, `KeyExchangeApart` | `LateCCS` | `LateCCS` |
| `Resumption` | | `ResumePerHostPort` | `ResumePerHostPort` | `ResumePerHostPort` |
| `NoCloseNotify` | yes | | yes | |
| `CloseUserCanceled` | | yes | | |
| `RenegAppData` | yes | yes | | yes |
| `FalseStart` | | | yes | |
| `RejectBrainpoolChain` | | | yes | |
| `LateVerify` | | `LateVerifyName` | | |
| `TLS13Padding` | | 16 | | |
| `FullRecords` | yes | yes | yes | yes |
| `NoTicketWithPSK` | | | | yes |
| `Nagle` | | yes | | |
| `TicketLifetime` | | yes | | |

| Alert for | `OpenSSL3` | `SunJSSE25` | `BoringSSL` | `NSS` |
|---|---|---|---|---|
| `FailureDHEPrimeTooSmall` | 40 | 47 | | |
| `FailureDHEPrimeTooLarge` | 47 | 47 | | |
| `FailureHandshakeEOF` | 50 | 40 | | |
| `FailureKeyExchangeSignature` | 51 | | | |
| `FailureUnofferedSuite` | 47 | 47 | 47 | 47 |
| `FailureCloseNotifyInHandshake` | | 0 | | |
| `FailureUnknownCA` | 48 | 46 | | |
| `FailureCertificateExpired` | 45 | 45 | | |
