# Conformance suite

Checks that this module's profiles behave like the real clients they imitate
when a server probes them. `lab/` is a Docker Compose project: probe servers,
the real clients, and a wiredin client running each profile. Every probe
connection is captured; the Go module here turns captures into transcripts
and compares them.

## What runs

- Probe servers (`lab/tlsprobe`, `lab/pyprobe`, `lab/fakedhe`), one probe per
  port: 8441–8455 nginx/OpenSSL, 8460–8467 Python, 8464–8465 and 8468–8469
  hand-built servers (see Probes), and 8470–8499 `lab/httpprobe` (see HTTP
  probes).
- Stack clients, each on the runtime and TLS library an app's linuxserver.io
  image runs, configured as the app configures it:
  - `dotnet`: .NET 10 HttpClient, self-contained on Alpine 3.24's OpenSSL
    3.5, as Radarr and Prowlarr ship;
  - `dotnet6`: the same on .NET 6, as Sonarr 4 ships;
  - `okhttp`: OkHttp 4.11 compiled by GraalVM 25.1 native-image (JDK 25.0.3),
    as NZBHydra2's core;
  - `python`: urllib on Alpine 3.24's Python 3.14, as SABnzbd;
  - `openssl`: a C client on OpenSSL's defaults, reading an HTTP/1.0
    response until the server closes;
  - `curl`: curl on the same OpenSSL.
- Browsers: real Firefox and Chrome under Selenium.
- Clients that run in no container: Edge, Safari and Chrome on Android on real
  devices (see Devices), and `android-okhttp` (`lab/clients/android`), OkHttp 5.5 in
  an app on an Android emulator (see Android). Only their HTTP is compared.
- `wiredin-<profile>` (`lab/clients/wiredin`), built from this checkout (`WIREDIN_SRC`,
  by default this repository), one container per profile:
  - `chrome`, `firefox`, `edge`, `safari`, `chrome-android` and
    `android-okhttp`: the `Chrome()`, `Firefox()`, `Edge()`, `Safari()`,
    `ChromeAndroid()` and `Android()` presets, the last four for HTTP only;
  - `dotnet`, `dotnet6`, `okhttp` and `python`: the `dotnet-10`, `dotnet-6`,
    `okhttp-jvm-25` and `python-urllib-3.14` presets;
  - `openssl`: the `openssl-3.5` preset without resumption, with
    close_notify, making the reference client's HTTP/1.0 request;
  - `curl`: the `curl-8.23` preset, offering only `http/1.1` to the TLS
    probes, where the reference runs with `--http1.1`.

  Like the reference clients, python, openssl and curl take a fresh connection
  per URL and dotnet, dotnet6 and okhttp exit with their pooled connections
  open.
- `capture-*` sidecars run tcpdump in each probe server's network namespace
  with segmentation offloads off, so each TCP segment is one socket write,
  and a 64 MiB buffer, so the HTTP probes' 4 MiB responses drop nothing
  (`results/pcap/http.log` has tcpdump's count). Each keeps only its own
  probe's address: once a client's container has exited, the bridge floods
  what is still sent to it to every port, so the FIN 8468 sends 2 s after the
  handshake showed up in every capture. `record` fails if two captures hold
  one client's connections to a port, as the later one would replace the
  first.
- Each client writes `results/ip/<name>.txt`: its address and start time, and
  an `end` line when it finishes. Docker reuses the addresses of exited
  containers, so connections are attributed by address and time: to the
  client whose span holds the connection, else to one within a second of
  it.

## Probes

| port | probe |
|---|---|
| 8441 | control: an ordinary TLS 1.2/1.3 config |
| 8442 | `ssl_ecdh_curve "X448 / X25519MLKEM768:X25519:..."`: a client that lists X448 is sent a HelloRetryRequest for it; others are unaffected |
| 8443 | P-256 as the first tier, TLS 1.3 only, one request per connection: a HelloRetryRequest on every handshake, including resumed ones |
| 8444 | TLS 1.2 only, server prefers `ECDHE-RSA-AES256-SHA384` (0xc028) |
| 8445 | ffdhe2048 as the first tier |
| 8446 | TLS 1.2 only, X448 preferred (the TLS 1.2 key exchange path) |
| 8447 | TLS 1.2, the server signs its key exchange with `rsa_pkcs1_sha224` |
| 8448 | normal certificate plus an unrelated extra certificate with a negative serial number |
| 8449 | normal certificate plus an unrelated extra brainpoolP256r1 certificate |
| 8450–8453 | leaf certificates on RSA-PSS, Ed448, brainpoolP256r1 and ML-DSA-65 keys (lab-only: public CAs don't issue these) |
| 8454 | TLS 1.2, finite-field DHE preferred over ECDHE: named ffdhe2048 prime, AES-GCM |
| 8455 | TLS 1.2, DHE preferred: DSA-style prime (generator not 2), AES-256-CBC-SHA256 with encrypt_then_mac |
| 8460 | TLS 1.3 post-handshake auth: CertificateRequest after the request, only to clients that advertise it |
| 8461 | TLS 1.2 renegotiation: two HelloRequests before the response (`?n=N` changes the count) |
| 8462 | handcrafted HelloRetryRequest with a cookie; logs the second ClientHello's extension order, then hangs up (fingerprint only, so every client fails). Clients dial `cookie-<name>.lab` so the log can tell them apart by SNI |
| 8463 | session resumption: issues TLS 1.3 tickets and records each connection's ClientHello, so the second request shows whether and how a client resumes |
| 8464–8465 | `fakedhe`: TLS 1.2 DHE with a 512-bit and a 9000-bit prime |
| 8466 | TLS 1.2 renegotiation interleaved: HelloRequest and the response headers together; the body after the renegotiation |
| 8467 | TLS 1.2: HelloRequest, then the server closes as soon as the client sends anything |
| 8468 | `fakedhe`: a raw TLS 1.2 ServerHello, then close_notify; closes 2 s later |
| 8469 | `fakedhe`: a raw TLS 1.3 ServerHello and ChangeCipherSpec, then FIN |

## WebSocket probe

`lab/wsprobe` records how a client opens, uses and closes WebSockets, a line per event:
the hello, the request head, each HTTP/2 frame, each WebSocket frame with the record it
came in, and how the connection ended. It is not part of the compose lab. Run it on its
own, trust the CA it writes, and point the client at it:

```
go run ./lab/wsprobe -out-ca ca.pem
```

| port | probe |
|---|---|
| 9443 | h2 and http/1.1, WebSockets over http/1.1 only |
| 9444 | h2 and http/1.1, WebSockets over both (RFC 8441) |
| 9445 | http/1.1 without TLS |
| 9446 | http/1.1 over TLS 1.2 |
| 9447 | as 9445, for WebSockets to two ports at once |

The path picks what the server does, such as `/ws/echo`, `/ws/deflate`, `/ws/mute`, which
never answers a Close, or `/ws/masked`, which breaks a rule. `/ws/code/<n>` closes with
code n. `_scripts` in
`lab/wsprobe/main.go` lists them all. The WebSocket behaviour in the presets comes from
Chrome, Firefox, Safari, .NET, OkHttp and curl run against it, and wiredin's own
connections were compared with theirs the same way.

A phone runs the scripts by itself. Start the probe with `-address` and the computer's
address on the phone's network, and `-ca-cert` and `-ca-key` for a CA such as the lab's.
Then open `http://<address>:9445/device` on the phone. The page has three parts: over HTTP,
over TLS and over HTTP/2. The last two each ask to accept a certificate. In the first,
Safari asks for a login; cancel it. `/device?more` is a short page with more messages to
compress and more close codes. `/device?last` has redirects, over HTTP, and WebSockets to a
server whose HTTP/2 connection has ended, over TLS. The page reports what the browser saw to `/result`, which
the probe logs.

## App probe

`lab/appprobe` is a Newznab indexer and a news server for one app at a time. It writes a file
per connection with the hello, each request head or HTTP/2 frame, the size of each record and
how the connection ended. It is not part of the compose lab. Run it on a Docker network with
the app, under the names `h1.lab` and `h2.lab`, and have the app trust the CA:

```
go run ./lab/appprobe -ca-cert ca.pem -ca-key ca.key -out results/apps
```

| port | probe |
|---|---|
| 443 | HTTP/1.1 over TLS, and h2 too for a name that starts with `h2` |
| 80 | HTTP/1.1 without TLS |
| 563 | NNTP over TLS |

The path or name picks what else it does, such as redirect, close late or show a bad
certificate; the comment at the top of `lab/appprobe/main.go` lists them. The `prowlarr`,
`nzbhydra2`, `nzbget` and `sabnzbd` presets come from those apps run against it, and wiredin's own
requests were compared with theirs the same way.

## HTTP probes

TLS hides HTTP from the pcaps, so `lab/httpprobe` (a Go program in this
module, compose profile `http`) terminates TLS itself, with a certificate the
lab CA signs for whatever name the client sends, and records what the client
says on top of it. Each connection becomes one `transcript.HTTPConn` in
`results/http/<server name>-<port>-<n>.json`, `n` counting handshakes per name
and port; it also holds the client's address and accept time, for
attribution by address as the pcaps are. `capture-http` records the same
connections' TCP segments and TLS records into `results/pcap/http.pcap`.

| port | probe |
|---|---|
| 8470 | h2: the script's requests answered plainly |
| 8471 | h2, the server's SETTINGS 500 ms after the client's first frame |
| 8472 | h2, `HEADER_TABLE_SIZE` 0, then 1024 just ahead of the first response's end |
| 8473 | h2, GOAWAY naming the first stream just ahead of its response's end |
| 8474 | h2, the first response's body without END_STREAM, then a 5-octet SETTINGS frame |
| 8475 | h2, a PUSH_PROMISE for `/pushed` ahead of the first response |
| 8476 | ALPN `http/1.1` only, `Connection: close` on each response |
| 8477 | HTTP/1.1 keep-alive |
| 8478 | h2 or HTTP/1.1, then idle until the client closes (the probe's cap is 10 minutes) |
| 8479 | h2, RST_STREAM(REFUSED_STREAM) on the first stream, the second answered, the TCP connection dropped when the third opens |
| 8480 | h2, `HEADER_TABLE_SIZE` 65536: the table size each encoder then announces |
| 8481 | h2, the TCP connection dropped when a POST opens a stream on a connection that already carried a request |
| 8482 | ALPN `http/1.1` only, the TCP connection dropped on the head of a POST, or a GET of `/stale`, on a reused connection |
| 8483 | h2, `/err/<fault>`: the response's body without END_STREAM, 50 ms later the frames of the connection error it names (`_faults` in `lab/httpprobe/faults.go`), and after another second the END_STREAM, for a client that let them pass |
| 8484 | h2, requests answered but no SETTINGS, nor an ACK, ever sent |
| 8485 | h2, RST_STREAM(REFUSED_STREAM) on every stream |
| 8486 | h2, `HEADER_TABLE_SIZE` 1048576 |
| 8487 | h2: a POST whose body's first octet comes 500 ms late, on a new connection and on a used one |
| 8488 | h2, PINGs never answered, then idle as 8478 |
| 8489 | h2, 16 MiB a response, sent as fast as the streams' windows allow whatever the connection's |
| 8490 | h2, RST_STREAM(HTTP_1_1_REQUIRED) on every stream; on any h2 port, on a GET of `/h1-required` |
| 8491 | h2, `INITIAL_WINDOW_SIZE` 0, raised to 65535 a second after the first response |
| 8492 | h2, `HEADER_TABLE_SIZE` 4294967295 |
| 8493 | ALPN `http/1.1` only, each response held back for 130 s |
| 8494 | the ClientHello gets no answer |
| 8495 | ALPN `http/1.1` only, TLS 1.2, `Connection: close` on each response, its session tickets without a lifetime (as crypto/tls's are) |
| 8496 | h2, close_notify and FIN a second after the first response, then a wait for the client's |
| 8497 | the same over HTTP/1.1 |
| 8498 | h2, RST_STREAM(INTERNAL_ERROR) on a connection's second stream |
| 8499 | ALPN `http/1.1` only, a 100 (Continue) 300 ms after a head with `Expect: 100-continue` |

Every port answers HTTP/1.1 to a client that agrees on it, any method on any
path, with `ok\n`, or 4 MiB for paths starting `/big`. `/lab/page`, as a
connection's first request, is the page a browser fetches from (below): the
probe answers it with a little HTML page and ends that connection as 8473 ends
its first response (GOAWAY, or `Connection: close` over HTTP/1.1), whatever the
port's twist, and marks the record `page`.

The probe reads TLS a record at a time and keeps each record's plaintext
length (`records`); `record` lines them up with the client's records in
`http.pcap` to see how they were grouped into socket writes, and notes the
client's TCP keep-alive probes. The probe sends no keep-alive probes of its
own.

```sh
sh lab/capture-http.sh                                   # about 8 minutes
go run ./cmd/conformance record -layer http -lab lab     # results/transcripts/<client>/http/<port>.json
go run ./cmd/conformance diff -layer http -lab lab -tier ci -prefix ""   # each reference client against its golden
go run ./cmd/conformance diff -layer http -lab lab -tier ci -baseline baseline-http.txt   # each wiredin-<profile> against its reference's
go run ./cmd/conformance diff -layer http -lab lab -tier browser -prefix ""   # Chrome and Firefox against their goldens
go run ./cmd/conformance diff -layer http -lab lab -tier browser -baseline baseline-http-browser.txt
```

`capture-http.sh` runs each ci client (dotnet, dotnet6, okhttp, python,
openssl, curl) once against `http-<client>.lab`, with `LAB_HTTP=1` picking the
HTTP branch of `tests.sh`: one `run` per port, so a run's requests share the
client's connections as the app's would. `post:` before a URL POSTs 1 KiB as
`application/octet-stream`; `late:` does the same with the body's first octet
500 ms after the client asks for it (.NET and OkHttp only). In this mode curl
takes all of a run's URLs in one process and offers h2. 8478 and 8488 are left
out: they idle for minutes (the `idle` set below). python and openssl, which
have no h2, stop at 8482.

It then runs `wiredin-<profile>` for the same clients: one `httpc.Client`
built from the profile per run, sending the reference client's caller headers
(its `User-Agent`, and `Content-Type` on a POST), so whatever else differs is
the profile's HTTP stack.

The browsers (compose profile `browsers`) run the same script as a page's
own script would: `drive.py` loads `/lab/page` from the run's origin, then
`fetch()`es the run's URLs one after another, same-origin, reading each body to
its end; a `post:` URL POSTs 1 KiB with the script's `content-type:
application/octet-stream`, and `hold:` URLs are fetched at once with the
page's thread blocked, so their bodies stay unread. A fetch is what the
`chrome` and `firefox` stacks model (`httpstacks.go` says how a navigation
differs). `record` drops the page's connection. Chrome opens a spare one
while it navigates and, over HTTP/1.1, sends the first fetch on it; that is
the fetch's connection, however early it was accepted. `wiredin-chrome` and
`wiredin-firefox` send what the page's script adds to each request: the page
as `Referer`, and on a POST its `Origin` and `content-type`, naming the
browser's own lab host so the values compare equal.
With `LAB_HTTP=nav` drive.py navigates to each GET URL instead, recorded as
`chrome-nav` and `firefox-nav`, to compare a navigation with a fetch; it
clicks a link for a `link:` URL and submits a form for a `form:` one. The
probe answers those hosts with a page whose icon is a `data:` URL, so the
browser does not ask for `/favicon.ico` as well, and `/big` with one of 4 MiB,
which it would otherwise download.

`sh lab/capture-http.sh ref` runs only the ci reference clients, `browser`
only the browsers, `wiredin` the ci profiles' wiredin clients and
`wiredin-browser` those of chrome and firefox; any mix of the four, all by
default. Eight more sets run only when named:

- `nav`: the browsers with `LAB_HTTP=nav`, as `chrome-nav` and
  `firefox-nav`. Their goldens are a tier of their own, `nav`
  (`golden -layer http -tier nav`), of what three runs agreed on. drive.py
  turns off Chrome's network time query and optimization hints: at its start
  it asks clients2.google.com for the time, and once it has the answer (after
  100 ms, or 15 s when Docker's way out is slow) it replaces its certificate
  verifier and drops every connection it has (its net log says "Cert verifier
  changed"), which used to land before, in or after the first navigation, or
  close an idle connection.
  Firefox's profile has `network.http.happy_eyeballs_enabled` on: Mozilla's
  rollout turns it on a second or two after a fresh profile's start, and
  Firefox then shares no connection it opened before.
- `wiredin-nav`: the same URLs from the chrome and firefox profiles on the
  `chrome-nav` and `firefox-nav` stacks (`HTTPStackByName`), as
  `wiredin-chrome-nav` and `wiredin-firefox-nav`, which `diff -tier nav`
  compares with the browsers' goldens.
- `idle`: every reference client at once, as `<client>-idle`
  (`http-<client>-idle.lab`), each with two runs side by side: two GETs on
  8478 (h2) and two on 8477 (HTTP/1.1), after which the client keeps its
  pool for `LAB_IDLE` seconds (400 by default) before it exits. The
  browsers keep their session open that long; curl, which exits once its
  transfers end, waits that long between its two (`--rate`). Firefox, the
  one client that PINGs an idle connection, also makes a GET on 8488, which
  never answers them. The sets named after `idle` run meanwhile, and the
  script waits for it at the end. The goldens are a tier of their own,
  `idle`, for the clients that keep connections (dotnet, dotnet6, okhttp,
  chrome, firefox); record them with the default `LAB_IDLE`, as Chrome's
  close is its session's end. `diff` allows the times in a step two seconds
  or a twentieth, whichever is more, and the TCP keep-alive's an eighth:
  Docker Desktop's kernel ticks at 100 Hz, so its timers of 41 s and more
  fire up to 5 s late (Chrome's 45 s came after 46 to 49).
- `wiredin-idle`: the same for every `wiredin-<profile>` but curl, as
  `wiredin-<profile>-idle`, which `diff -tier idle` compares with its
  reference's. They agree. Chrome closed nothing within 400 s, since it only
  drops a connection idle past 300 s when the next request comes.
- `more`: the reference clients that speak h2, as `<client>-more`, at once
  against 8490 to 8499 and with requests the other sets do not make, on 8470,
  8476 to 8478, 8484 and 8487. A word may say how to ask for its URL:
  `cookie:` and `cookies:` send cookies, `field:` a 3 KiB header, `expect:`
  asks for a 100 (Continue), `headers:` sends headers .NET respells, and
  `lenN:` POSTs N octets. `wait:N` pauses for N
  seconds, and `cookie:a=1;b=2` gives a browser's page those cookies. Its runs
  that take minutes (`LAB_HTTP=wait`, up to six) go side by side with the quick
  ones. The goldens are a tier of their own, `more`.
- `wiredin-more`: the same for the `wiredin-<profile>` clients, as
  `wiredin-<profile>-more`, which `diff -tier more` compares with its reference's.
- `wiredin-device`: all of those for `edge`, `chrome-android` and `safari`, whose
  references are devices (below), which `diff -tier device` compares with their
  goldens. Only safari idles.
- `wiredin-android`: all of those but the navigations for `android-okhttp`, whose
  reference is an app (below), which `diff -tier android` compares with its goldens.

### Devices

Edge on Windows, Chrome on Android and Safari on iOS run in no container, so
their goldens come from real devices that opened a page:

```sh
sh lab/capture-device.sh iphone 192.168.1.2 1000   # prints the link to open; the address is this machine's
docker rm -f wiredin-device-iphone                 # when the page says it is done
go run ./cmd/conformance device -lab lab iphone safari
go run ./cmd/conformance golden -layer http -lab lab -tier device
```

`sh lab/capture-http.sh wiredin-device`, `record` and `diff -layer http -lab lab -tier
device -baseline baseline-http-device.txt` then compare wiredin with them.

The device warns about the lab CA's certificate, Safari at every port. After
eight taps, which record navigations, `httpprobe/device.html` fetches the runs of
`tests.sh` by itself, each from a port of its own, and then waits seven minutes to
show when idle connections close. `device` files the records as the lab's runs of
the client it names, and replaces the device's address with the lab's hosts and its
`Accept-Language` with `en-US,en;q=0.9`; a HEADERS frame's `len` stays the
device's. It leaves out 8489, and takes a close after 10 s of silence for the end of the run, except on
8478. `golden -tier device` needs all three devices' transcripts, and `record`
clears them, so run `device` for each right before it.

A device's tap run begins with `warned:`, a page reloaded behind the
certificate warning, or `hop:`, a link from another port.

The devices reached the probe through Docker's relay, so their goldens say nothing
of socket writes or TCP keep-alive, and a close may read `fin` where the lab sees a
reset. `lab/capture-native.ps1` records what the relay hides: elevated on Windows, it opens
the ports to the local network, records them with pktmon and waits for `<dir>/stop`, while
`httpprobe`, built as `<dir>/httpprobe.exe`, runs beside it. The devices then open
`https://<address>:8470/lab/typed/1`, whose walk asks what the first one leaves open: an address
typed by hand, a script's own headers, a GET on a stale HTTP/1.1 connection, PINGs after
HTTP_1_1_REQUIRED and 330 s of silence. `transcript.ParseConns` reads its pcapng. Its records have
no goldens; `TestMergeSafariOrder`, `TestH1RequiredPing` and `TestCloseResets` hold what
they showed.

### Android

`lab/clients/android` is an app that runs `tests.sh`'s HTTP runs on OkHttp 5.5, each in a process of
its own, against an `httpprobe` on the device itself. It needs a device adb can root, so an
emulator with a system image that has no Google Play:

```sh
export JAVA_HOME=<JDK 17>
sh lab/clients/android/build.sh <sdk> "$PWD/lab/results/device/certs/ca.pem" "$PWD/lab/results/android"
ADB=<sdk>/platform-tools/adb sh lab/clients/android/capture.sh emulator-5554   # about 8 minutes
go run ./cmd/conformance record -layer http -lab lab
go run ./cmd/conformance golden -layer http -lab lab -tier android
```

`sh lab/capture-http.sh wiredin-android`, `record` and `diff -layer http -lab lab -tier android
-baseline baseline-http-android.txt` then compare wiredin with it. The goldens come from
Android 17's image (Conscrypt 370399999). The app's hello equals
`testdata/stacks/android-okhttp.hex`, a phone's, but for the server name, given the group list `Client.java` sets: the image's Conscrypt leaves X25519MLKEM768 out by
default. It is an app of the lab's own, so its User-Agent is OkHttp's.

### Recording and comparing

```sh
sh lab/capture-http.sh idle wiredin-idle ref browser wiredin wiredin-browser nav wiredin-nav   # about 12 minutes
go run ./cmd/conformance record -layer http -lab lab
go run ./cmd/conformance diff -layer http -lab lab -tier idle -prefix ""   # each reference client against its golden
go run ./cmd/conformance diff -layer http -lab lab -tier idle              # each wiredin-<profile>-idle against its reference's
```

`record -layer http` groups the records by client (the server name) and port,
in accept order. It drops connections that carried no request: sockets a
browser opened ahead of need and closed unused, which Chrome opens or not
from one run to the next. `golden`, `diff`, `steps` and `compare` take
`-layer http` as well; the goldens are `golden/<client>/http/<port>.json`.
`golden` replaces a client's whole directory, so put back what it must not
hold: two captures have no golden, as no two runs agree on them. On 8489 how
the streams' DATA and WINDOW_UPDATEs interleave varies; what Chrome's four streams
depend on there, `TestPriorityChain` checks. On 8485 curl's last
connection ends in `close:fin` or `close:reset`, likely by whether curl
exits before it has read the probe's last octets.

Some of a reference client's own steps come and go between runs, so a port may
have more than one golden: `<port>.json`, `<port>~2.json` and on, each a run of
the real client. `diff` compares each connection with the one it is closest to.
`golden -add` keeps the goldens there are and stores the last run's transcripts
that differ from all of them:

```sh
sh lab/capture-http.sh more ref browser
go run ./cmd/conformance record -layer http -lab lab
go run ./cmd/conformance golden -layer http -lab lab -tier ci -add   # and -tier browser, -tier more
```

The variants there are come from eight runs of the ref, browser and `more`
sets, and two more of `more` with its long runs. They are curl's two
WINDOW_UPDATEs for a stream, which a short response may beat (8470, 8473, 8478,
8491, 8492, 8498), its FIN or reset after a broken rule and Chrome's (8483),
.NET's `c:ping` around a response (8473, 8483), its writes when a window opens
(8491) and its FIN or reset once the server hung up (8496), OkHttp's
`RST_STREAM(CANCEL)` for a request given up as the connection goes (8478),
where Chrome announces a table size (8492), and idle times near a rounding.
Leave a port without a golden out of `-add`, which would make it one.

`httpc/internal/layout/testdata/spelling-*.jsonl` hold how both .NET versions
write a header set an app gives them, one per line, from the lab client:
`docker run --rm -v <dir>:/s --entrypoint /app/lab wiredin-lab-dotnet spell
/s/cases.json`, where `cases.json` is a list of lists of `[name, value]`.
With `WIREDIN_SPELLING_DIR` set, `TestSpellDotNet` reads the two files there
instead, so more cases need no commit.

### HTTP steps

`transcript.NormalizeHTTP` turns a record into steps. Settings, stream ids,
frame order, priorities and HPACK representations are exact; the values of
`:authority`, `host` and `user-agent` are masked as `*`.

| step | meaning |
|---|---|
| `alpn:h2,http/1.1` | the ALPN list the hello offered; `alpn:-` none |
| `s:settings 3=100` | the server's SETTINGS (id=value), placed among the client's frames by when it was written; `s:settings len=5` the malformed one |
| `s:fault hpack-index` | the malformed frames 8483 sent, by the name in the request's path |
| `s:goaway last=1 NO_ERROR`, `s:rst s1 REFUSED_STREAM`, `s:push_promise s1 promised=2` | the other server frames a client reacts to |
| `c:settings 1=65536,2=0,4=6291456,6=262144,grease` | the client's SETTINGS in wire order; GREASE ids (`0x?a?a`) are `grease` |
| `c:wu s0 +15663105` | a grant: until the window's first refill, a WINDOW_UPDATE larger than what has reached it (so a raise that races a short response reads the same either way) |
| `c:wu s7 used=50%` | refills in a run: the smallest increment as a share of the window (nearest 10%); `grow` when one exceeded the window |
| `c:ping n=3 gap=<1s p=down` | a run's PINGs: count, `idle=58s` when the connection had been silent for over a second, longest gap (`<10ms`, `<100ms`, `<1s`, `<10s`, or in seconds), payloads `zero`, `down`, `up` or `other`; `c:ping ack` an ACK |
| `c:headers s1 end_stream end_headers dep=0 w=255 excl` | HEADERS with its flags and priority (weight as on the wire) |
| `c:hf idx:2 :method=GET` | one HPACK representation: `idx`, `inc` (incremental indexing), `noidx`, `never`, with the table index of the field or its name; `h=n`, `h=v`, `h=nv` mark Huffman names and values; `c:hf size=0` a table size update |
| `c:continuation s1 end_headers` | CONTINUATION; the block's fields follow the frame that ends it |
| `c:data s5 len=1024 end_stream` | DATA; ` late` when it is its stream's first and came over 250 ms after the HEADERS |
| `c:data s1 len=2097152 end_stream` | a request body over 65535 octets, whole: its frames, and the records and writes they fall in, follow the server's window updates, so they are left out |
| `c:priority s3 dep=0 w=200` | PRIORITY |
| `c:rst s3 CANCEL`, `c:goaway last=0 NO_ERROR debug="shutdown\x00"` | RST_STREAM, GOAWAY with its debug data, and `idle=52s` after a silence, as for a PING |
| `c:h1 GET /a HTTP/1.1`, `c:h1h Accept: */*`, `c:h1body chunked=1000,24` | an HTTP/1 request line, each header line as sent (` (lf)` without its CR), and the body's framing |
| `c:w[pre+settings+wu headers]` | a client socket write (from the pcap) and the TLS records in it, space-separated; each record names the pieces of plaintext that end in it, `+`-joined: `pre` (the preface), `settings`, `wu` (a grant), `headers`, `cont`, `data`, `prio`, `rst`, `goaway`, or `head` and `body` over HTTP/1; `~` a record nothing ends in. SETTINGS ACKs, PINGs and refills are left out, and a write left with nothing is dropped: when they leave follows how the client reads. A record split over TCP segments joins them into one write |
| `tcp:keepalive after=45s every=45s` | the client's TCP keep-alive probes (from the pcap): how long the connection sat idle before the first, and the median time between them |
| `close:close_notify idle=90s` | how it ended: `close_notify` or `fin` (the client), `reset`, `error`, `server` (the probe), `cap`, `shutdown`; `idle=` rounds the time since the last frame either side sent, when over a second |

The write and keep-alive steps follow the frame steps, ahead of the close.
`diff` checks them only in a connection whose golden has one of the kind,
so a golden recorded without the pcap is still compared on the rest.

A run is the WINDOW_UPDATE and PING frames between two other steps: how many
the client sends and where they fall follows how fast it reads, so a run
keeps only its distinct shape. The client's SETTINGS ACK is dropped, since
whether it leaves before the first request is a race in most clients, and so
are WINDOW_UPDATEs on a stream the server reset, since whether one leaves
before the client reads the reset is a race too. So are refills of a stream
whose whole response fit in its window: none was needed, and Chrome returns a
stream's window as its page reads the body, so its refill for 8470's 4 MiB
(half of its 6 MiB window) went out before END_STREAM arrived in one run of
three.

## What the HTTP baselines hold

`baseline-http.txt` and `baseline-http-browser.txt` hold races that a wiredin
client lost in some of its last four runs and the reference in none of its own.
None shows in every run. The `more`, `nav` and `idle` tiers need no baseline. The lines are:

- `wiredin-okhttp 8474`: GOAWAY and RST_STREAM are two writes in both, which
  Nagle's algorithm sometimes joins.
- `wiredin-dotnet 8474` and `wiredin-dotnet6 8473`: whether octets of the server
  are unread as the client closes, which makes its FIN a reset.
- `wiredin-chrome 8485` and `wiredin-firefox 8475`: whether a frame leaves before
  or after the answer to the one before it, on some stream.
- `wiredin-chrome 8481`: a last write the server's close cut short.

`baseline-http-device.txt` holds what the lab and a device's surroundings change:

- `size=` on 8472, 8480, 8486 and 8492: whether the server's SETTINGS arrive before
  the first request, so which one announces the table size. `wiredin-edge` did both
  on 8480.
- `close:reset` for `close:fin` on 8483 and 8497: Docker's relay ends a device's
  connection its own way (inferred; the lab's Chrome resets there too).
- `close:fin idle=2s` on the `-nav` clients: the lab client waits after a click.
  Edge's user took longer, which is its extra WINDOW_UPDATE.
- 8485 and `wiredin-safari 8483`: which of two frames that cross is seen first.
- `close:reset` for `close:fin` on every client's own close of `wiredin-safari`: Safari
  resets them, as `capture-native.ps1` showed; the relay made that a FIN.
- `wiredin-safari-more 8490`: Safari PINGs a connection whose stream was reset with
  HTTP_1_1_REQUIRED every 2 s. So does the stack, but the lab client closes sooner.

`baseline-http-android.txt` holds writes Nagle's algorithm joins or not (8474, 8478) and which of
two frames that cross is seen first (8485), on which the app's own runs differ as well.

The .NET and OkHttp lab clients exit with their pools open, as the reference
processes do, but 100 ms after their last response: Go exits sooner than those
runtimes, and cut off what was still to be written, or met an answer in flight
with a reset.

The probes a TCP keep-alive sends to a server that stopped answering are in no
set. Firefox's were compared once, by dropping what reached port 8477 in the
probe's network namespace: both it and `wiredin-firefox` probed every second and
reset the connection 30 s after the last answer.

## Tiers

`refs.json` names each profile's reference client per tier. `nav`, `idle`, `more`,
`device` and `android` are HTTP tiers, described with their capture sets above. The `ci` tier
pairs each stack profile with its stack client; the `browser` tier holds real
Firefox 161 and Chrome 158 (headless, under Selenium, a fresh profile per
test) as references for the browser presets. The goldens were recorded with
Chrome for Testing 158; the Chrome image now installs Google Chrome stable,
since Chrome for Testing sends an extra extension (0x12e0) that Chrome does
not, so a rebuilt lab runs whatever Chrome is current. The HTTP goldens are
Google Chrome 159.0.8154.58's, which the chrome preset's captures include,
and Firefox 161.0's. `diff` compares
`wiredin-<profile>` (`-prefix` changes that) with the reference's goldens.

## Running

```sh
sh lab/run-all.sh                      # about 10 minutes; results in lab/results/
go run ./cmd/conformance record -lab lab
go run ./cmd/conformance diff -lab lab -tier ci -baseline baseline.txt
go run ./cmd/conformance diff -lab lab -tier browser -baseline baseline-browser.txt
```

`diff` exits 1 only for differences not in the baseline. `run-all.sh` runs
`record` and both diffs at the end.

To refresh the goldens after a reference client changes:
`go run ./cmd/conformance golden -lab lab -tier ci` (and `-tier browser`;
`-layer http` after `capture-http.sh` and `record -layer http`).

## Capturing hellos

```sh
sh lab/capture-hellos.sh   # results in lab/results/hellos/
```

builds the stack clients and `hellocap` (`cmd/hellocap -serve`), which
answers as `hello-<client>.lab` with a certificate the lab CA signs, gives
each connection tickets and one HTTP/1.1 response and closes. Each client
makes two requests, so `hello-<client>.lab-1.hex` is its first hello and
`-2.hex` its next, which offers the first one's session where the client
resumes (.NET 10, OkHttp and curl; not .NET 6, Python or plain OpenSSL). The copies
in `testdata/stacks` (first hellos) and `testdata/stacks/resumed` are named
by runtime version, so a version bump adds files.

To see what is not stable between two runs, keep a copy of
`lab/results/transcripts` and run
`go run ./cmd/conformance compare <copy> lab/results/transcripts`.

To read one transcript as normalized steps:
`go run ./cmd/conformance steps lab/results/transcripts/dotnet/8442.json`.

## What the browser baseline holds

`NSS()` and `BoringSSL()` match Firefox and Chrome step for step on every
probe's first connection, except for these classes, none of them stack
settings:

- Extra connections. The browsers open more connections per test than the
  wiredin client (a second fetch, preconnects, retries after a failed
  handshake); Firefox's second connection to 8461 resumes the first's
  session. Most baseline lines are these.
- TLS False Start on 8446, 8454 and 8455. Chrome False Starts, but
  its request leaves before the server's Finished only when it is ready
  first, and on the lab's loopback that is a race: its two connections to
  8444 differ. The profile writes as soon as it is asked to and wins it.
- 8461: Chrome sometimes closes before answering the second HelloRequest;
  its own connections differ from run to run.

## Reading a diff

`wiredin-dotnet 8442 conn0 step6 want=c:w[20 22] got=c:w[20]` means: on
port 8442, in the first connection, the reference client wrote a
ChangeCipherSpec and a handshake record in one socket write, and the profile
wrote only the ChangeCipherSpec.

Steps are aligned per connection by their longest common subsequence, so a
line is one run of differing steps, comma-separated, starting at the
reference's step `step<n>`: `want=` is empty for steps only the profile took,
`got=` for steps only the reference took. `wiredin-curl 8470 missing` means
the reference has a golden for the port and the profile has no transcript.

Steps: `c:`/`s:` is the side; `w[...]` a socket write and the record types
that complete in it (until that side's first application data); `hs<n>` a
cleartext handshake message; `alert<level>.<desc>` a cleartext alert; `ccs`;
`rec<n>` an encrypted handshake or alert record (TLS 1.2); `app` where
application data first flows (its interleaving is timing, so it is one step);
`close:prompt` the connection closed within a second of its last write (which
side closes first is then a race), `close:<c|s|both>-idle` it sat idle and
that side's timeout closed it, `close:none` neither side closed it during the
capture.

## What the ci baseline holds

Nothing: the stack profiles match their stack clients step for step on every
probe. On 8467 the JDK writes its ChangeCipherSpec and Finished apart and
Nagle's algorithm joins them, so OkHttp's own capture could split them; it
did not in 300 connections, and the profile writes them as one.

## Cleaning up

```sh
cd lab && docker compose --profile clients --profile browsers --profile http down -v
```
