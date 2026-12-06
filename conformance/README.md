# Conformance suite

Checks that this module's profiles behave like the real clients they imitate
when a server probes them. `lab/` is a Docker Compose project: probe servers,
the real clients, and a wiredin client running each profile. Every probe
connection is captured; the Go module here turns captures into transcripts
and compares them.

## What runs

- Probe servers (`lab/tlsprobe`, `lab/pyprobe`, `lab/fakedhe`), one probe per
  port: 8441–8455 nginx/OpenSSL, 8460–8467 Python, 8464–8465 and 8468–8469
  hand-built servers (see Probes).
- Stack clients: `dotnet` (.NET HttpClient on OpenSSL), `okhttp` (OkHttp on
  JSSE), `python` (urllib on OpenSSL), `curl` (OpenSSL).
- Browsers: real Firefox and Chrome under Selenium.
- `wiredin-<profile>` (`lab/clients/wiredin`), built from this checkout (`WIREDIN_SRC`,
  by default this repository), one container per profile:
  - `chrome` and `firefox`: the `Chrome()` and `Firefox()` presets;
  - `dotnet`, `okhttp`, `python` and `curl`: the ClientHello each stack
    client sent to the control probe (`lab/clients/wiredin/hellos`, read with
    `ParseClientHello`) on its stack: `OpenSSL3()` with .NET's two
    differences, `SunJSSE25()`, `OpenSSL3()` without resumption, and that
    with close_notify. Like the reference clients, python and curl take a
    fresh connection per URL and dotnet and okhttp exit with their pooled
    connections open.
- `capture-*` sidecars run tcpdump in each probe server's network namespace
  with segmentation offloads off, so each TCP segment is one socket write.
- Each client writes `results/ip/<name>.txt`: its address and start time, and
  an `end` line when it finishes. Docker reuses the addresses of exited
  containers, so connections are attributed by address and time.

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

## Tiers

`refs.json` names each profile's reference client per tier. The `ci` tier
pairs each stack profile with its stack client; the `browser` tier holds real
Firefox 161 and Chrome 158 (headless, under Selenium, a fresh profile per
test) as references for the browser presets. `diff` compares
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
`go run ./cmd/conformance golden -lab lab -tier ci` (and `-tier browser`).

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
- 8444: Chrome sends its request before the server's Finished, as TLS False
  Start would; Go does not False Start.
- 8449: Chrome rejects the chain that carries an unrelated brainpoolP256r1
  certificate and closes without an alert; Go's x509 accepts it.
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
`got=` for steps only the reference took.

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

The stack profiles match their stack clients step for step on every probe
except these:

- `wiredin-dotnet 8466` (two lines, one difference): when the server
  interleaves a HelloRequest with application data, .NET fails the
  renegotiation after the server answers its new ClientHello and then sends
  close_notify; the stack sends that close_notify as soon as it has sent the
  new ClientHello, one flight early.
- `wiredin-okhttp 8467`: whether the renegotiation's ChangeCipherSpec and
  Finished leave in one segment or two depends on how fast the server closes;
  OkHttp itself split them in one run of three. The two lines are the
  profile splitting them where the golden has one write.

## v1 ClientHello goldens

`testdata/v1hellos/*.hex` (at the repository root) are the ClientHellos the v1
fork sent for impersonate's six app profiles; `TestV1Hellos` checks this
module renders the same bytes apart from random, session ID and key share
data. They are frozen: v1 is no longer re-recorded.

## Cleaning up

```sh
cd lab && docker compose --profile clients --profile browsers down -v
```
