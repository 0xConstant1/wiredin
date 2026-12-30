# Build your own HTTP behaviour

`Profile.HTTP` is an `HTTPStack`: plain data that says how a client writes
requests and keeps connections. You can change one field of a built-in or write a
whole client. This guide builds a small one, then documents every field.

- [Change a built-in](#change-a-built-in)
- [Build one step by step](#build-one-step-by-step)
- [Header templates](#header-templates)
- [HTTPStack](#httpstack)
- [HTTP/1](#http1)
- [HTTP/2](#http2)
  - [Settings and windows](#settings-and-windows)
  - [Priorities](#priorities)
  - [HPACK](#hpack)
  - [How frames are written](#how-frames-are-written)
  - [Flow control and pings](#flow-control-and-pings)
  - [Ending a connection](#ending-a-connection)
  - [When HTTP/2 does not work](#when-http2-does-not-work)
  - [Rules the server can break](#rules-the-server-can-break)
- [Connections](#connections)
- [Retries](#retries)
- [Expect: 100-continue](#expect-100-continue)
- [Checking your stack](#checking-your-stack)

## Change a built-in

Take a built-in and set the field. `HTTPStackByName` returns a copy of your own:

```go
p := wiredin.Chrome()
p.HTTP, _ = wiredin.HTTPStackByName("chrome")
p.HTTP.Conn.IdleTimeout = 30 * time.Second
c, err := httpc.New(p)
```

To keep a stack and vary it, `Clone` it first. The struct holds slices and
pointers, so a plain assignment shares them:

```go
other := p.HTTP.Clone()
other.H2.Settings[0].Value = 4096 // p.HTTP keeps its own
```

[Presets](presets.md#http-stacks-by-name) lists the built-ins, and
[`httpstacks.go`](../httpstacks.go) is their source, with what was measured.

## Build one step by step

Say you want to pass for `acme-sync/2.1`, a program that sends its own headers in a
fixed order and speaks HTTP/1.1 and HTTP/2.

**1. Start from a hello.** The HTTP stack comes on top of a TLS profile. This one
borrows OkHttp's on the JDK, which offers `h2` and `http/1.1`:

```go
p, err := wiredin.Preset("okhttp-jvm-25")
if err != nil {
	return err
}
p.Name = "acme-sync"
```

**2. Say how it writes HTTP/1.** The template lists the headers in wire order. The
entry without a name is where your request's own headers go:

```go
h1 := wiredin.H1Stack{
	Headers: wiredin.HeaderTemplate{
		{Name: "Host", Kind: wiredin.FieldComputed, Pin: true},
		{Name: "User-Agent", Value: "acme-sync/2.1", Kind: wiredin.FieldDefault, Pin: true},
		{Name: "Accept", Value: "*/*", Kind: wiredin.FieldDefault},
		{Kind: wiredin.FieldCaller},
		{Name: "Content-Length", Kind: wiredin.FieldComputed},
	},
}
```

A request with one header of its own, `X-Token`, now goes out as:

```
GET /sync HTTP/1.1
Host: example.com
User-Agent: acme-sync/2.1
Accept: */*
X-Token: secret
```

**3. Say how it speaks HTTP/2.** `PseudoOrder`, `HPACK.Huffman` and `HPACK.Insert`
have no default, so set them. Everything else can wait:

```go
h2 := &wiredin.H2Stack{
	Settings: []wiredin.H2Setting{
		{ID: wiredin.SettingEnablePush, Value: 0},
		{ID: wiredin.SettingInitialWindowSize, Value: 1 << 20},
	},
	ConnWindowIncrement: 15 << 20,
	PseudoOrder: [4]wiredin.PseudoHeader{
		wiredin.PseudoMethod, wiredin.PseudoScheme, wiredin.PseudoAuthority, wiredin.PseudoPath,
	},
	Headers: wiredin.HeaderTemplate{
		{Name: "user-agent", Value: "acme-sync/2.1", Kind: wiredin.FieldDefault, Pin: true},
		{Name: "accept", Value: "*/*", Kind: wiredin.FieldDefault},
		{Kind: wiredin.FieldCaller},
		{Name: "content-length", Kind: wiredin.FieldComputed},
	},
	HPACK: wiredin.HPACKPolicy{
		Huffman:     wiredin.HuffmanShorter,
		IndexStatic: wiredin.StaticSpan(1, 61),
		Insert:      wiredin.InsertRegular,
	},
}
```

**4. Say how it keeps connections.** Without an `IdleTimeout` every request dials:

```go
p.HTTP = wiredin.HTTPStack{
	H1: h1,
	H2: h2,
	Conn: wiredin.ConnPolicy{
		IdleTimeout:  90 * time.Second,
		TCPKeepAlive: 30 * time.Second,
		Retry: wiredin.RetryPolicy{
			H1Stale: wiredin.Resend{Mode: wiredin.RetrySafe},
			H2Stale: wiredin.Resend{Mode: wiredin.RetrySafe},
		},
	},
}
```

**5. Use it.** `httpc.New` validates the stack and names the field at fault:

```go
c, err := httpc.New(p)
if err != nil {
	return err
}
defer c.Close()
```

[`httpc/example_test.go`](../httpc/example_test.go) runs this client.

To copy a real program, capture it first. The
[conformance lab](../conformance/README.md#http-probes) records every frame and
header a client sends, and a packet capture with a TLS key log shows the rest.

## Header templates

`H1.Headers` and `H2.Headers` are `HeaderTemplate`s, lists of `TemplateField`. They
place the headers the client's library writes around the ones your request carries.

| Field | Meaning |
|---|---|
| `Name` | the name in wire case; empty only for the caller slot; lowercase in an HTTP/2 template |
| `Value` | what `FieldDefault` writes |
| `Kind` | who decides the value, below |
| `Pin` | your header of this name goes to this entry's place; without it, your header stays among your own and this entry writes nothing |
| `OnCaller` | what happens to your value, below |
| `Hashed` | this entry and its `Hashed` neighbours leave in the order of a CoreFoundation dictionary, as Safari's do |
| `Secure` | a `FieldDefault` that goes out over `https` and `wss` alone, as `Sec-Fetch-Site` does; your own header of the name still goes out |
| `Plain` | a `FieldDefault`'s value over `http` and `ws`; empty means `Value` |

| `Kind` | Writes |
|---|---|
| `FieldCaller`, no name | your headers that no other entry places, in your order |
| `FieldCaller`, a name | your header of that name, here; nothing when you sent none |
| `FieldComputed` | `Host`, `Content-Length`, `Transfer-Encoding` or `Expect`, when the request needs it; `traceparent`, with a new trace ID and span ID for each request |
| `FieldDefault` | `Value`, unless you sent the header |

| `OnCaller` | Your header of that name |
|---|---|
| `CallerKeep` (zero) | keeps your value |
| `CallerOverride` | gets the entry's value instead |
| `CallerAppend` | gets each item of the entry's comma-separated `Value` that it lacks, for `FieldDefault` only |

What `Pin` changes, with an `Accept` the caller sends after `X-Token`:

```go
unpinned := wiredin.HeaderTemplate{
	{Name: "Accept", Value: "*/*", Kind: wiredin.FieldDefault},
	{Kind: wiredin.FieldCaller},
} // X-Token, Accept: the caller's order

pinned := wiredin.HeaderTemplate{
	{Name: "Accept", Value: "*/*", Kind: wiredin.FieldDefault, Pin: true},
	{Kind: wiredin.FieldCaller},
} // Accept, X-Token: the template's place, the caller's value
```

The rules:

- A template has at most one caller slot, and each name once. Without a slot your
  headers go last.
- A template that leaves out `Host` gets it first. One that leaves out
  `Content-Length` or `Transfer-Encoding` gets it last, when the request needs it.
- An empty template sends `Host` and then your headers in your order.
- An HTTP/2 template cannot name connection-specific fields such as `connection`.
  `Host` becomes `:authority` there.

`HTTPStack.Spelling` applies before the template. It is what the client's library
makes of the headers its app adds:

| `Spelling` | Names and values |
|---|---|
| `SpellingKept` (zero) | go out as you gave them |
| `SpellingDotNet` | are parsed and rewritten as .NET 10 does, so `a,b` becomes `a, b` |
| `SpellingDotNet6` | the same as .NET 6 does it, which joins `Cookie` headers with a comma |

## HTTPStack

| Field | Meaning | Zero value |
|---|---|---|
| `H1` | [HTTP/1 requests](#http1) | HTTP/1.1, your header order |
| `H2` | [HTTP/2](#http2) | nil: never speaks h2, and the hello must not offer it |
| `Conn` | [keeping and reusing connections](#connections) | a new connection per request |
| `Expect` | [waiting for a 100](#expect-100-continue) | nil: every body goes at once |
| `Spelling` | [header spelling](#header-templates) | as given |
| `WebSocket` | [opening and speaking WebSockets](#websockets) | nil: `DialWebSocket` fails |

## HTTP/1

`H1Stack`:

| Field | Meaning | Zero value |
|---|---|---|
| `Version` | `H1Version11` or `H1Version10`; 1.0 never reuses a connection | 1.1 |
| `Headers` | the header template | your order |
| `BodyHeaders` | the template of a request with a body or a length of 0 | `Headers` |
| `Case` | how your header names are rewritten, below | as given |
| `HeadLines` | each line of the head goes out in a record and a socket write of its own, then the body (NZBGet) | off |
| `BodyWrite` | how head and body are grouped, below | one record |
| `MergeMax` | with `BodyApart`, head and body still share a write when together they are at most this many octets | never |
| `FailNoNotify` | a request that fails before its response head closes the socket without close_notify | off |
| `LastNotifies` | a connection that ends with its response, as after `Connection: close`, sends close_notify whatever `Stack.NoCloseNotify` says | off |
| `Connect` | the template of the `CONNECT` request to a proxy; `Host` and `Proxy-Authorization` are its computed values | `Host`, then `Proxy-Authorization` |

| `Case` | Your header names |
|---|---|
| `CaseAsGiven` (zero) | as you wrote them |
| `CaseTitle` | Python's `str.title()`: `x-api-key` becomes `X-Api-Key` and `x2y` becomes `X2Y` |
| `CaseTemplate` | the template's spelling for names it has |

| `BodyWrite` | On the wire |
|---|---|
| `BodyWithHead` (zero) | the head and up to 16 KiB of body in one TLS record |
| `BodyApart` | the head alone, then the body |
| `BodyRecordApart` | a record each, in one socket write |

## HTTP/2

`H2Stack` has many fields, and most can stay zero. `PseudoOrder`, `HPACK.Huffman`
and `HPACK.Insert` cannot.

### Settings and windows

| Field | Meaning | Zero value |
|---|---|---|
| `Settings` | the SETTINGS entries, an `H2Setting{ID, Value}` each, in wire order | an empty SETTINGS frame |
| `ConnWindowIncrement` | the connection's WINDOW_UPDATE after SETTINGS | none |
| `StreamWindowIncrement` | a WINDOW_UPDATE for each stream right after its HEADERS (Firefox) | none |
| `StreamWindowSize` | raises each stream's window to this size, in curl's way: two WINDOW_UPDATEs that each hold the whole difference | none |
| `FirstStreamID` | the first request's stream, an odd number; OkHttp starts at 3 | 1 |
| `PseudoOrder` | the order of `PseudoMethod`, `PseudoAuthority`, `PseudoScheme` and `PseudoPath` | not allowed |
| `Headers` | the header template, in lowercase | your order |
| `BodyHeaders` | as in HTTP/1 | `Headers` |
| `SplitCookies` | your `Cookie` goes out as a field per pair, as browsers do | one field |

Setting IDs with a name are `SettingHeaderTableSize`, `SettingEnablePush`,
`SettingMaxConcurrentStreams`, `SettingInitialWindowSize`, `SettingMaxFrameSize`,
`SettingMaxHeaderListSize`, `SettingEnableConnectProtocol` and
`SettingNoRFC7540Priorities`. Any other ID goes out as given, which is how you send
a GREASE setting.

Set `StreamWindowIncrement` or `StreamWindowSize`, not both.

### Priorities

| Field | Meaning | Zero value |
|---|---|---|
| `Priority` | the priority data in HEADERS, below | nil: no PRIORITY flag |
| `PriorityChain` | each stream depends on the newest one still open (Chrome); needs `Priority` | off |
| `PriorityFrames` | PRIORITY frames after the preface, an `H2PriorityFrame{StreamID, Priority}` each | none |

`H2Priority` has `StreamDep`, `Exclusive` and `Weight`. `Weight` is the wire value,
which is one less than the weight: Chrome's 220 is `Weight: 219`. The newer
`priority` header is an ordinary header, so put it in the template:

```go
{Name: "priority", Value: "u=1, i", Kind: wiredin.FieldDefault, Pin: true},
```

### HPACK

`HPACKPolicy` is how the encoder represents fields. The server sees every choice.

| Field | Meaning | Zero value |
|---|---|---|
| `Huffman` | `HuffmanNever`, `HuffmanShorter` (when it is shorter) or `HuffmanAlways` | not allowed |
| `Insert` | which literals enter the dynamic table: `InsertNone`, `InsertRegular` (regular fields and `:authority`) or `InsertAll` | not allowed |
| `IndexStatic` | the static table entries, 1 to 61, whose full matches go out as an index | none |
| `Never` | lowercase names always sent never-indexed, such as `authorization` | none |
| `NoIndex` | lowercase names `Insert` leaves out, pseudo-headers included | none |
| `MaxTableSize` | the encoder's own limit on the table | 4096 |
| `IgnoreMaxTableSize` | drops a table size of 2^32-1 from the server (OkHttp) | off |
| `AnnounceUnchanged` | announces the table size after every HEADER_TABLE_SIZE, changed or not (nghttp2) | off |
| `Literal` | which entry names a literal's name, below | `NameMatching` |
| `NeverShortCookies` | a cookie under 20 bytes goes out never-indexed (nghttp2, Firefox) | off |
| `MaxEntryPercent` | a field above this share of the table stays out of it (nghttp2 75, Firefox 50) | no limit |

`IndexStatic` is a set. `StaticSpan(1, 61)` holds the whole table and
`StaticIndexes(2, 3, 4, 6, 7)` the entries you list. `Has` tests for one.

| `Literal` | Names |
|---|---|
| `NameMatching` (zero) | the static entry equal to the field, else the first static entry with its name, else the newest dynamic one |
| `NameFirst` | the first static entry with the name, else the newest dynamic one (.NET, nghttp2) |
| `NameLast` | the oldest dynamic entry with the name, else the last static one (Firefox) |

### How frames are written

| Field | Meaning | Zero value |
|---|---|---|
| `Start` | when the first request goes: `StartImmediately`, `StartAfterSettings` (once the server's SETTINGS arrive) or `StartSoon` (then, or after a millisecond) | immediately |
| `Writes` | how frames share records and writes, below | a record per request head and per run of DATA |
| `EndStreamAlone` | a body ends with an empty DATA frame (.NET) | END_STREAM on its last DATA |
| `EmptyBodyInHeaders` | a body known to be empty ends with the HEADERS (Chrome) | an empty DATA frame |

| `H2Writes` field | Meaning |
|---|---|
| `RequestWithPreface` | the first request's HEADERS share the preface's write; needs `StartImmediately` |
| `HeadersWithBody` | HEADERS wait for the body's first DATA and share its record |
| `BodyFirst` | a request waits until its body yields data (curl); needs `HeadersWithBody` |
| `Data` | `DataAtOnce` as the body yields it, `DataBuffered` holds up to 32 KiB (.NET), `DataFilled` fills each frame to 16 KiB (OkHttp) |
| `ControlRecords` | the preface and each control frame get a record of their own (OkHttp) |

### Flow control and pings

`Flow` is a `FlowPolicy`, when the client hands window back to the server:

| Field | Meaning | Zero value |
|---|---|---|
| `UpdateDivisor` | after 1/n of the window is consumed | 2 |
| `StreamUpdate` | after this many octets of a stream instead (Safari) | `UpdateDivisor` |
| `Growth` | doubles a stream's window up to `WindowGrowth.Max` while the window is what limits it (.NET); needs `Ping` | fixed windows |
| `SmallAfter` | returns whatever was consumed once the last update is this old (Chrome) | waits for the share |

`Ping` is an `RTTProbe`, the PINGs .NET measures the round trip with. nil sends
none.

| Field | Meaning |
|---|---|
| `Burst` | this many in a row before `Interval` applies |
| `Interval` | then at most one per interval; required |
| `Payload` | `PayloadCountDown` (-1, -2, ...) or `PayloadZero`; required |
| `CarryWindowUpdate` | returns the connection's window right before each |

`Idle` is an `H2Idle`, where an idle HTTP/2 connection differs from `Conn`. nil
follows `Conn`.

| Field | Meaning | Zero value |
|---|---|---|
| `Timeout` | how long it may idle | not kept |
| `NoTimeout` | it stays until the server ends it (Chrome); leave `Timeout` 0 | off |
| `TCPKeepAlive` | its TCP keep-alive | no probes |
| `Ping` | a PING once nothing was read for this long | none |
| `RequestPing` | a PING after a request's HEADERS when nothing was read for this long (Chrome) | none |
| `PingTimeout` | ends the connection when a PING goes unanswered this long | waits forever |
| `H1Required` | an `H1RequiredPing`: after a stream was reset with HTTP_1_1_REQUIRED the connection stays open and pings every `Unused`, or every `Used` once a stream got a response, until `MaxUnanswered` go unanswered (Safari) | as others do |

### Ending a connection

`GoAway` is a `GoAwayPolicy`:

| Field | Meaning | Zero value |
|---|---|---|
| `Drain` | after the server's GOAWAY: `DrainUntilIdle` (the idle timeout ends it), `DrainClose` (with its last stream) or `DrainUntilNextRequest` (the next request finds and closes it) | `DrainUntilIdle` |
| `OnError` | after an error of the server's: `ErrorClose` closes the socket, `ErrorGoAway` says GOAWAY first, `ErrorGoAwayAndResets` resets each stream too | `ErrorClose` |
| `OnClose` | closing an idle one: `CloseQuiet`, `CloseGoAway` (unless the server sent one) or `CloseGoAwayAlways` | `CloseQuiet` |
| `OnHangup` | says GOAWAY when the server closes the connection | off |
| `CloseDebug` | the debug data of `OnClose`'s GOAWAY | none |
| `ErrorNoNotify` | no close_notify after an error (curl) | off |
| `ErrorLinger` | leaves the socket open this long after an error (curl, 1 s) | closes at once |
| `TooLargeResets` | a frame above the maximum size ends in a TCP reset (Chrome) | reads it first |
| `Rules` | an `ErrorRule` for each broken rule that is answered in a way of its own, [below](#rules-the-server-can-break) | `OnError` |

`ResetRetires` (on `H2Stack`) stops using a connection for new requests after a
stream error other than REFUSED_STREAM (OkHttp).

### When HTTP/2 does not work

| Field | Meaning | Zero value |
|---|---|---|
| `Refused` | what the hello offers after an origin answered without h2 | the same hello |
| `NoSettings` | what it offers after a server's first frame was not SETTINGS | the same hello |
| `H1Required` | what happens to a request the server reset with HTTP_1_1_REQUIRED | it fails |

`Refused` and `NoSettings` are `RefusalKeepOffering` (zero), `RefusalNoALPN` (.NET)
or `RefusalH1Only`.

| `H1Required` | The request |
|---|---|
| `H1FallbackNone` (zero) | fails |
| `H1FallbackRequest` | goes out again over HTTP/1.1; the next one tries h2 |
| `H1FallbackReused` | the same, and closes an h2 connection that had carried others (curl) |
| `H1FallbackOrigin` | goes out again, and the origin gets HTTP/1.1 from then on (Chrome) |

### Rules the server can break

An `ErrorRule` in `GoAway.Rules` says how the client answers one cause:

| Field | Meaning |
|---|---|
| `Cause` | the broken rule, below |
| `Action` | `RuleDefault`, `RuleIgnore` (goes on), `RuleFatal` (makes a stream error end the connection) or `RuleCancel` (ends it as if nothing were wrong: NO_ERROR for each stream and the connection, as Safari) |
| `Code` | the error code to send; 0 keeps the rule's |
| `Debug` | the GOAWAY's debug text; `{delta}` and `{window}` stand for a flow-control error's numbers |

```go
goAway := wiredin.GoAwayPolicy{
	OnError: wiredin.ErrorGoAway,
	Rules: []wiredin.ErrorRule{
		{Cause: wiredin.CausePushEnabled, Action: wiredin.RuleIgnore},
		{Cause: wiredin.CausePush, Code: wiredin.H2InternalError, Debug: "no push"},
	},
}
```

`Code` is an RFC 9113 error code: `H2NoError`, `H2ProtocolError`, `H2InternalError`,
`H2FlowControlError`, `H2SettingsTimeout`, `H2StreamClosed`, `H2FrameSizeError`,
`H2RefusedStream`, `H2Cancel`, `H2CompressionError`, `H2ConnectError`,
`H2EnhanceYourCalm`, `H2InadequateSecurity` or `H2HTTP11Required`. A `Code` or a
`Debug` needs an `OnError` that writes a GOAWAY.

| Cause | The server sent | Can be ignored |
|---|---|---|
| `CauseFrameSize` | a control frame of a length its type forbids | |
| `CausePingSize` | a PING that is not 8 octets | |
| `CauseDataTooLarge` | DATA above the client's maximum frame size | |
| `CauseFrameTooLarge` | any other frame above it | |
| `CauseDataStreamID` | DATA on stream 0 | |
| `CauseHeadersStreamID` | HEADERS on stream 0 | yes |
| `CauseSettingsStreamID` | SETTINGS on a stream | |
| `CausePingStreamID` | PING on a stream | |
| `CauseWindowIncrement` | a WINDOW_UPDATE of 0 for the connection | |
| `CauseStreamWindowIncrement` | a WINDOW_UPDATE of 0 for a stream (a stream error) | |
| `CausePadding` | DATA with more padding than payload | |
| `CauseMalformedFrame` | any other frame that cannot be parsed | |
| `CauseHeaderBlock` | a frame in the middle of a header block | |
| `CauseContinuation` | a CONTINUATION outside a header block | yes |
| `CauseHPACKIndex` | a header block naming an entry past both tables | |
| `CauseHPACKTableSize` | a table size above the client's | |
| `CauseHPACKTruncated` | a header block that ends inside a field | |
| `CauseCompression` | any other header block that cannot be decoded | |
| `CausePreface` | a first frame that is not SETTINGS | yes |
| `CausePushEnabled` | ENABLE_PUSH 1, which only a client may send | yes |
| `CausePushSetting` | ENABLE_PUSH above 1 | yes |
| `CauseWindowSetting` | an INITIAL_WINDOW_SIZE above 2^31-1 | yes |
| `CauseFrameSizeSetting` | a MAX_FRAME_SIZE outside 2^14 to 2^24-1 | yes |
| `CauseConnWindow` | an update that grows the connection's window past 2^31-1 | yes |
| `CauseStreamWindow` | the same for a stream (a stream error over WINDOW_UPDATE) | yes |
| `CauseConnData` | DATA beyond the connection's window | yes |
| `CausePush` | a PUSH_PROMISE after the client turned push off | |
| `CausePingTimeout` | nothing for `H2Idle.PingTimeout` after a PING | |

## Connections

`Conn` is a `ConnPolicy`:

| Field | Meaning | Zero value |
|---|---|---|
| `IdleTimeout` | how long a connection may idle | not kept: a new one per request |
| `IdleCheck` | when idle ones past it close, below | on a timer |
| `IdleCheckEvery` | `IdleOnRequest` checks at most this often (curl) | every request |
| `Hangup` | what happens to an idle HTTP/1 connection the server closed, below | closed at the next request |
| `CloseResets` | a connection the client ends closes with a TCP reset (Safari) | a FIN |
| `MaxAge` | a connection this old is not used again (curl); needs an `IdleCheck` other than `IdleOnTimer` | no limit |
| `ForgetAfter` | forgets that an origin refused h2 after this long without a request (.NET) | never |
| `TCPKeepAlive` | the time before the first TCP keep-alive probe | no probes |
| `ProbeInterval` | the time between unanswered probes | the time before the first |
| `TCPUserTimeout` | how long sent data may go unacknowledged, on Linux only (Firefox, 30 s) | the kernel's |
| `LongKeepAlive` | probes every `Idle` once an HTTP/1 request has run for `After` (Firefox) | `TCPKeepAlive` |
| `Retry` | [which failed requests go out again](#retries) | only refused streams |

| `IdleCheck` | Idle connections past the timeout close |
|---|---|
| `IdleOnTimer` (zero) | when it passes |
| `IdleOnSocketRequest` | when a request needs a new connection (Chrome) |
| `IdleOnRequest` | when any request starts (curl) |

| `Hangup` | An idle connection the server closed |
|---|---|
| `HangupOnRequest` (zero) | closes when the next request looks at it |
| `HangupAtOnce` | closes as the server does (Firefox) |
| `HangupReset` | is reset at the checks of `IdleOnSocketRequest`, which it needs (Chrome) |
| `HangupUnseen` | gets the next request, which fails and falls to `Retry.H1Stale` (OkHttp) |

## Retries

`Conn.Retry` is a `RetryPolicy`. It covers requests that failed before any response
byte. Each cause has a `Resend`:

| Field | After |
|---|---|
| `H1Stale`, `H2Stale` | a reused connection closed or failed |
| `H1New`, `H2New` | a connection's first request ended that way |
| `H2Reset` | an HTTP/2 stream was reset with an unusual code (Firefox) |
| `ConnError` | the server broke an HTTP/2 rule; `ConnErrorCauses` narrows it to some |

| `Resend` field | Meaning |
|---|---|
| `Mode` | `RetryNone` (zero), `RetryUnanswered` (any request), `RetrySafe` (`GET`, `HEAD` and other safe methods, and a head that was never sent) or `RetryNoBody` |
| `Max` | how many times; 0 means 1 |
| `EOFOnly` | only after a clean close, HTTP/1 only (.NET) |
| `ReusedOnly` | only on a reused connection, for `H2Reset` only (OkHttp) |

The rest of the policy:

| Field | Meaning | Zero value |
|---|---|---|
| `MaxAttempts` | how many times a request is sent in all, whatever the cause; then `Max`, `RefusedMax` and `RefusedReusedOnly` stay zero | each cause counts its own |
| `RefusedMax` | how often a refused HTTP/2 stream is resent | 5 |
| `RefusedReusedOnly` | only when its connection had carried another request (OkHttp 5) | always |
| `RefusedLimit` | gives up a connection that refused this many streams | keeps it |

## Expect: 100-continue

`Expect` is an `ExpectPolicy`, how a request that carries `Expect: 100-continue`
waits for the server before it sends the body. nil does not wait.

| Field | Meaning | Zero value |
|---|---|---|
| `Timeout` | sends the body after this long without an answer | waits for one |
| `Above` | adds the header to an HTTP/1.1 request whose body is longer than this or of unknown length (curl) | never adds it |
| `BodyOnSuccess` | sends the body after a final response below 300 too (.NET, curl) | off |
| `Retry417` | resends without the header after a 417; needs `Above` | off |

The template places the header `Above` adds with an entry
`{Name: "Expect", Kind: wiredin.FieldComputed}`.

## WebSockets

`WebSocket` is a `WebSocketStack`. Its zero value opens a WebSocket on a connection of
its own, with the headers RFC 6455 asks for after yours, sends each message in one frame
and never compresses:

```go
s := p.HTTP
s.WebSocket = &wiredin.WebSocketStack{
	Headers: wiredin.HeaderTemplate{
		{Name: "Host", Kind: wiredin.FieldComputed, Pin: true},
		{Name: "User-Agent", Value: "acme-sync/2.1", Kind: wiredin.FieldDefault, Pin: true},
		{Kind: wiredin.FieldCaller},
		{Name: "Sec-WebSocket-Extensions", Value: "permessage-deflate", Kind: wiredin.FieldDefault},
	},
	CloseTimeout: 10 * time.Second,
}
```

The opening request:

| Field | Meaning | Zero value |
|---|---|---|
| `Headers` | the header template; `Origin`, `Sec-WebSocket-Key`, `Upgrade`, `Connection` and `Sec-WebSocket-Version` can be computed | yours, then those that are needed |
| `H2` | [over HTTP/2](#websockets-over-http2) | never |
| `Redirects` | how many redirects of the opening request it follows (Safari) | none |
| `RedirectHeaders` | the header template of a request that follows one, over HTTP/1.1 | `Headers` |
| `PlainRedirectHeaders` | the same over `ws://` | `RedirectHeaders` |
| `NoALPN` | the hello offers no protocol (.NET, curl) | `http/1.1` alone |
| `NoCertCompression` | the hello lacks compress_certificate (Firefox) | as in other hellos |
| `Queue` | opens one at a time: `QueuePort` to each host and port (Chrome, Safari), `QueueHost` to each host (Firefox) | all at once |
| `QueueDelay` | the wait before the next one (Chrome) | none |

Messages:

| Field | Meaning | Zero value |
|---|---|---|
| `FragmentRing` | cuts messages where a ring buffer of this size, which every message passes through, wraps around (Chrome) | never cuts |
| `FragmentAbove` | leaves messages up to this size whole all the same | cuts any |
| `HeaderApart` | writes the header of a frame with a longer payload than this on its own (Firefox, OkHttp) | never |
| `WriteMax` | the most octets in one write (OkHttp) | no limit |
| `DeflateMin` | does not compress shorter messages (OkHttp, Firefox) | compresses all |
| `DeflateSmaller` | sends a message as it is if compressing does not shrink it, when each is compressed alone (Firefox) | off |
| `DeflateShrinks` | the same for every message (Safari) | off |
| `AnswerInPieces` | writes the header, the mask and the payload of a Pong, or of a Close that answers the server, one by one (Safari) | in one write |
| `PongEvery` | sends an empty Pong this often (.NET) | never |

The end:

| Field | Meaning | Zero value |
|---|---|---|
| `AppCloses` | the server's Close waits for your `Close` (.NET, OkHttp, curl) | answered at once, with the same code and reason |
| `CloseTimeout` | how long the server may take to answer a Close | no limit |
| `HangupTimeout` | how long it may then take to end the connection | none, the client ends it |
| `OnFault` | what a server that broke the protocol is told: `FaultSilent`, `FaultCode` for a Close with the RFC's code, `FaultReason` for one with Chrome's words, `FaultProtocol` for one with 1002 whatever the fault (Safari) | nothing |
| `SilentFaults` | faults it hangs up on without that Close (Safari) | none |
| `UTF8AtOnce` | finds bad UTF-8 at its first octet, unless compressed (Chrome, Safari) | once the message is whole |
| `BadCloseCodes` | the server's close codes that are a fault; any other is taken and echoed (Chrome, Firefox) | those RFC 6455 forbids |
| `CloseCodes` | instead, the codes below 3000 that are not a fault; nor are 3000 to 4999 (Safari) | as `BadCloseCodes` says |
| `BadCodeUnanswered` | takes a Close with a bad code as one without a code, and hangs up without answering (Safari) | a fault |
| `Ignores` | faults that do not end the WebSocket: `FaultMasked`, `FaultLength`, `FaultUTF8`, `FaultCloseCode` | all do |

### WebSockets over HTTP/2

`H2` is a `WebSocketH2`. It is used on an HTTP/2 connection whose server allows it.

| Field | Meaning | Zero value |
|---|---|---|
| `Headers` | the header template, in lowercase; there is no key | yours |
| `Priority` | the priority in the HEADERS frame | the stack's |
| `DataMax` | the most octets in a DATA frame | the server's limit |
| `EndStream` | the client's Close ends the stream (Chrome) | left half open |
| `Resets` | ends each stream with RST_STREAM(NO_ERROR) (Safari) | only what the server leaves open, with CANCEL |
| `Remembers` | opens an HTTP/2 connection for a WebSocket when the origin allowed one before (Firefox) | only takes an open one |
| `FaultEndsConn` | a fault ends the whole connection (Firefox) | ends the stream |

## Checking your stack

`Validate` reports the first thing a client could not run. `httpc.New` calls it for
you:

```go
s := p.HTTP
s.Conn.IdleCheck = wiredin.IdleOnRequest
s.Conn.IdleTimeout = 0
fmt.Println(s.Validate())
// wiredin: http: conn: idle check without an idle timeout, which keeps none idle
```

It refuses unknown enum values, malformed templates, values HTTP/2 forbids, and
fields that contradict each other, as the tables above note.

A stack can also live in a file. [Profile JSON](profile-json.md#http-stacks) has a
key for every field here.
