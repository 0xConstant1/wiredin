# Profiles as JSON

A profile can live in a file: the hello, the TLS stack and the HTTP stack. wiredin
keeps its own presets this way, in [`presets/`](../presets).

- [Save and load](#save-and-load)
- [The profile](#the-profile)
- [The spec](#the-spec)
- [TLS stacks](#tls-stacks)
- [HTTP stacks](#http-stacks)
- [HTTP value names](#http-value-names)

## Save and load

```go
b, err := wiredin.MarshalProfileJSON(p)
if err != nil {
	return err
}
if err := os.WriteFile("mine.json", b, 0o644); err != nil {
	return err
}
```

```go
b, err := os.ReadFile("mine.json")
if err != nil {
	return err
}
p, err := wiredin.UnmarshalProfileJSON(b)
```

Loading validates everything and refuses keys it does not know, so a typo does not go
unnoticed. `MarshalSpecJSON` and `UnmarshalSpecJSON` do the same for the hello alone.

An easy way to a first file is to save the preset nearest to what you want and edit
it.

## The profile

```json
{
  "version": 3,
  "name": "acme-sync",
  "browser_versions": ["2"],
  "spec": {
    "version": 1,
    "cipher_suites": ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
    "extensions": [
      {"name": "server_name"},
      {"name": "supported_groups", "groups": ["x25519", "secp256r1"]},
      {"name": "signature_algorithms", "schemes": ["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"]},
      {"name": "application_layer_protocol_negotiation", "protocols": ["http/1.1"]},
      {"name": "supported_versions", "versions": ["TLS 1.3"]},
      {"name": "key_share", "groups": ["x25519"]}
    ]
  },
  "stack": "openssl3",
  "http": "urllib"
}
```

| Key | Meaning |
|---|---|
| `version` | the format's version, 3; older ones are still read |
| `name` | `Profile.Name` |
| `browser_versions` | the client versions it matches; `Profile.Version` is the newest |
| `captured` | the exact versions captured, for your records |
| `spec` | the hello, [below](#the-spec) |
| `stack` | a name or an object, [below](#tls-stacks) |
| `http` | a name or an object, [below](#http-stacks); left out, a new HTTP/1.1 connection per request |

## The spec

| Key | `ClientHelloSpec` field |
|---|---|
| `version` | the spec format's version, 1 |
| `cipher_suites` | `CipherSuites` |
| `extensions` | `Extensions`, in wire order |
| `compression_methods` | `CompressionMethods`; left out, just 0 |
| `no_session_id` | `NoSessionID` |
| `shuffle_extensions` | `ShuffleExtensions` |

Suites, groups, schemes and extensions go by their IANA names. `"GREASE"` stands for a
GREASE value, and a value without a name is written as `"0x1234"`, with four digits.

An extension has a `name` and the keys of its type:

| `name` | Keys |
|---|---|
| `supported_groups` | `groups` |
| `key_share` | `groups`, `reuse_x25519` |
| `ec_point_formats` | `formats` |
| `signature_algorithms`, `signature_algorithms_cert`, `delegated_credentials` | `schemes` |
| `application_layer_protocol_negotiation` | `protocols` |
| `application_settings_new` | `protocols`, `settings` (hex per protocol), `code_point` |
| `supported_versions` | `versions`: `"TLS 1.0"` to `"TLS 1.3"` |
| `psk_key_exchange_modes` | `modes` |
| `compress_certificate` | `algorithms` |
| `record_size_limit` | `limit` |
| `padding` | `length` |
| `encrypted_client_hello` | `hpke_suites` (each `kdf` and `aead`), `payload_lengths` |
| `server_name`, `status_request`, `session_ticket`, `pre_shared_key`, `GREASE` and the others [the handshake knows](client-hello.md#extensions) | none |
| any other | `data`, the body in hex |

## TLS stacks

`stack` is the name of a built-in: `boringssl`, `nss`, `openssl3`, `sunjsse25`,
`conscrypt` (Android), `dotnet`, `dotnet6`, `urllib`, `curl`, `nzbget` or `go`, the zero `Stack`.

A changed stack is an object with Go's field names, and the enums and alert kinds as
numbers. Fields you leave out are zero:

```json
{
  "Alerts": {"3": 50, "7": 48},
  "Renegotiation": 1,
  "FullRecords": true,
  "Writes": {"HRRCCS": 1, "LateClientKeys": true}
}
```

This form is easier to write by marshalling a `Stack` you built in Go. [TLS
behaviour](tls-stack.md) explains the fields.

## HTTP stacks

`http` is the name of [a built-in](presets.md#http-stacks-by-name), or an object:

```json
{
  "h1": {
    "headers": [
      {"name": "Host", "kind": "computed", "pin": true},
      {"name": "User-Agent", "value": "acme-sync/2.1", "kind": "default", "pin": true},
      {"kind": "caller"},
      {"name": "Content-Length", "kind": "computed"}
    ]
  },
  "h2": {
    "settings": [
      {"id": "ENABLE_PUSH", "value": 0},
      {"id": "INITIAL_WINDOW_SIZE", "value": 1048576}
    ],
    "conn_window_increment": 15728640,
    "pseudo_order": [":method", ":scheme", ":authority", ":path"],
    "headers": [
      {"name": "user-agent", "value": "acme-sync/2.1", "kind": "default", "pin": true},
      {"kind": "caller"}
    ],
    "hpack": {"huffman": "shorter", "index_static": [[1, 61]], "insert": "regular"}
  },
  "conn": {
    "idle_timeout_ms": 90000,
    "retry": {"h1_stale": {"mode": "safe"}, "h2_stale": {"mode": "safe"}}
  }
}
```

Every key is the Go field's name in snake_case, so [Build your own HTTP
behaviour](http-stack.md) documents them all. The differences:

- **Times** are in milliseconds and end in `_ms`: `IdleTimeout` is `idle_timeout_ms`.
- **Enums** go by the names below.
- **`index_static`** is a list of runs, each `[first, last]`.
- **Settings** go by their RFC name, such as `INITIAL_WINDOW_SIZE`, or as `"0x000a"`.
- **Error codes** go by their RFC name, such as `INTERNAL_ERROR`.
- **`GoAway`** is `goaway`, and **`TCPKeepAlive`** `tcp_keep_alive_ms`.

## HTTP value names

The first name of each row is the zero value, which you can leave out, except where
noted.

| Key | Values |
|---|---|
| `spelling` | `kept`, `dotnet`, `dotnet6` |
| `h1.version` | `1.1`, `1.0` |
| `h1.case` | `as_given`, `title`, `template` |
| `h1.body_write` | `with_head`, `apart`, `record_apart` |
| `kind` of a header, required | `caller`, `computed`, `default` |
| `on_caller` of a header | `keep`, `override`, `append` |
| `conn.idle_check` | `timer`, `socket_request`, `request` |
| `conn.hangup` | `on_request`, `at_once`, `reset`, `unseen` |
| `mode` of a resend | `none`, `unanswered`, `safe`, `no_body` |
| `h2.pseudo_order`, required | `:method`, `:authority`, `:scheme`, `:path` in your order |
| `h2.start` | `immediately`, `after_settings`, `soon` |
| `h2.writes.data` | `at_once`, `buffered`, `filled` |
| `h2.hpack.huffman`, required | `never`, `shorter`, `always` |
| `h2.hpack.insert`, required | `none`, `regular`, `all` |
| `h2.hpack.literal` | `matching`, `first`, `last` |
| `h2.ping.payload`, required | `count_down`, `zero` |
| `h2.goaway.drain` | `until_idle`, `close`, `until_next_request` |
| `h2.goaway.on_error` | `close`, `goaway_and_resets`, `goaway` |
| `h2.goaway.on_close` | `quiet`, `goaway`, `goaway_always` |
| `h2.refused`, `h2.no_settings` | `keep_offering`, `no_alpn`, `h1_only` |
| `h2.h1_required` | `none`, `request`, `reused`, `origin` |
| `action` of a rule | `default`, `ignore`, `fatal`, `cancel` |
| `websocket.queue` | `none`, `port`, `host` |
| `websocket.on_fault` | `silent`, `code`, `reason`, `protocol` |
| `websocket.silent_faults` | `masked`, `reserved`, `opcode`, `control`, `length`, `continuation`, `unfinished`, `utf8`, `close_code`, `deflate` |
| `websocket.ignores` | `masked`, `length`, `utf8`, `close_code` |

A rule's `cause`, and those in `conn_error_causes`, are the Go names in snake_case
without `Cause`: `CausePushEnabled` is `push_enabled`. They are `frame_size`,
`ping_size`, `data_too_large`, `frame_too_large`, `data_stream_id`,
`headers_stream_id`, `settings_stream_id`, `ping_stream_id`, `window_increment`,
`stream_window_increment`, `padding`, `malformed_frame`, `header_block`,
`continuation`, `hpack_index`, `hpack_table_size`, `hpack_truncated`, `compression`,
`preface`, `push_enabled`, `push_setting`, `window_setting`, `frame_size_setting`,
`conn_window`, `stream_window`, `conn_data`, `push` and `ping_timeout`.
