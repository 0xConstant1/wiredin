package wiredin

import (
	"reflect"
	"time"
)

// The built-in HTTP stacks hold what the conformance lab measured (conformance/golden/<client>/
// http): frames, heads, write grouping from the pcap, and from the idle set (port 8478 for
// h2, 8477 for HTTP/1.1, 400 s idle) each client's idle close and TCP keep-alive probes.

// dotNetHTTP is .NET 10's SocketsHttpHandler.
//
// Accept-Encoding is what AutomaticDecompression = GZip | Brotli writes, as the lab client
// and the *arr apps it stands for configure it; .NET itself sends none. DecompressionHandler
// appends each encoding a caller's Accept-Encoding lacks (EncodingExists compares the token,
// case aside), so the field appends. Host is pinned: SocketsHttpHandler writes Host first
// even when the caller set it. .NET writes content headers (Content-Type) after the request
// headers, and Content-Length, pinned, last.
//
// Its HPACK encoder indexes only :method GET and POST, :path "/" and :scheme (static 2, 3,
// 4, 6 and 7); any other method or path is a literal named by entry 2 or 4.
//
// On port 8479 it resent a refused stream on the same connection but failed a request whose
// connection dropped with no response, so its HTTP/2 resends nothing stale. Its HTTP/1 does,
// from source: HttpConnection marks a request retryable when the server closed the
// connection before any response byte and the request has no content (or its
// Expect: 100-continue was not yet released), and HttpConnectionPool resends such a request
// up to MaxConnectionFailureRetries (3) times, whatever its method. On ports 8481 and 8482
// it failed a POST whose reused connection dropped, over either protocol.
//
// It holds a request's HEADERS for its body: HEADERS, DATA and the empty END_STREAM frame
// went out as one record (port 8470).
//
// It closed connections idle since the start of their pool at 75 s, h1 and h2 alike, with
// a bare FIN: PooledConnectionIdleTimeout (1 min) is checked every quarter of it from the
// pool's start. It sent no TCP keep-alive probe in 400 s.
func dotNetHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Kind: FieldCaller},
				{Name: "Accept-Encoding", Value: "gzip, br", Kind: FieldDefault, OnCaller: CallerAppend},
				{Name: "Content-Type", Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
			},
		},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingEnablePush, Value: 0},
				{ID: SettingInitialWindowSize, Value: 65535},
			},
			ConnWindowIncrement: 67043329,
			FirstStreamID:       1,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoScheme, PseudoAuthority, PseudoPath,
			},
			Headers: HeaderTemplate{
				{Kind: FieldCaller},
				{Name: "accept-encoding", Value: "gzip, br", Kind: FieldDefault, OnCaller: CallerAppend},
				{Name: "content-type", Kind: FieldCaller},
				{Name: "content-length", Kind: FieldComputed, Pin: true},
			},
			HPACK: HPACKPolicy{
				Huffman:     HuffmanNever,
				IndexStatic: StaticIndexes(2, 3, 4, 6, 7),
				Insert:      InsertNone,
				Literal:     NameFirst,
			},
			Writes:         H2Writes{HeadersWithBody: true},
			EndStreamAlone: true,
			// Growth's cap is SocketsHttpHandler's MaxHttp2StreamWindowSize default; a 4 MiB
			// body does not reach it.
			Flow: FlowPolicy{UpdateDivisor: 8, Growth: &WindowGrowth{Max: 16 << 20}},
			// Burst and Interval are RttEstimator's constants; the lab saw one PING per response.
			Ping: &RTTProbe{
				Burst:             4,
				Interval:          2 * time.Second,
				Payload:           PayloadCountDown,
				CarryWindowUpdate: true,
			},
			GoAway:  GoAwayPolicy{Drain: DrainClose},
			Refused: RefusalNoALPN,
		},
		Conn: ConnPolicy{
			IdleTimeout: 75 * time.Second,
			Retry:       RetryPolicy{H1Stale: Resend{Mode: RetryNoBody, Max: 3}},
		},
	}
}

// dotNet6HTTP is .NET 6's: .NET 10's without the WINDOW_UPDATE before each PING. The lab
// measured the same writes, idle close and resends.
func dotNet6HTTP() HTTPStack {
	s := dotNetHTTP()
	s.H2.Ping.CarryWindowUpdate = false
	return s
}

// okHTTP4 is OkHttp 4.11's, on the JDK.
//
// After the caller's headers BridgeInterceptor sets a body's Content-Type and its
// Content-Length or Transfer-Encoding, replacing the caller's with its own, so the framing
// fields are pinned and override the caller's. It then adds Host, Connection,
// Accept-Encoding and User-Agent, each only when the caller set none, so those are not.
//
// On ports 8479, 8481 and 8482 OkHttp resent a request whose connection dropped on a new
// connection, a POST included, which is RetryUnanswered: its retry ignores the method. On
// port 8473 it closed the connection the server's GOAWAY drained only when the next request
// looked for one, and left the last one open until the process exited.
//
// Its Http2Writer flushes after the preface and each control frame, and a request's HEADERS
// with its body: the preface, SETTINGS, WINDOW_UPDATE and first request went out as four
// records in one write, a POST's HEADERS and DATA as one record, and on port 8474 GOAWAY and
// RST_STREAM as two records in one write. Under a 64 KiB HEADER_TABLE_SIZE (port 8480) it
// announced its Hpack.Writer cap, 16384.
//
// ConnectionPool closed connections idle for its 5-minute keep-alive, at 300 s, by closing
// the socket: close_notify and no GOAWAY. From source, evictAll closes them the same way.
// It sent no TCP keep-alive probe in 400 s.
func okHTTP4() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Headers: HeaderTemplate{
				{Kind: FieldCaller},
				{Name: "Content-Type", Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true, OnCaller: CallerOverride},
				{Name: "Transfer-Encoding", Kind: FieldComputed, Pin: true, OnCaller: CallerOverride},
				{Name: "Host", Kind: FieldComputed},
				{Name: "Connection", Value: "Keep-Alive", Kind: FieldDefault},
				{Name: "Accept-Encoding", Value: "gzip", Kind: FieldDefault},
				{Name: "User-Agent", Value: "okhttp/4.11.0", Kind: FieldDefault},
			},
		},
		H2: &H2Stack{
			Settings:            []H2Setting{{ID: SettingInitialWindowSize, Value: 16 << 20}},
			ConnWindowIncrement: 16711681,
			FirstStreamID:       3,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoPath, PseudoAuthority, PseudoScheme,
			},
			Headers: HeaderTemplate{
				{Kind: FieldCaller},
				{Name: "content-type", Kind: FieldCaller},
				{Name: "content-length", Kind: FieldComputed, Pin: true, OnCaller: CallerOverride},
				{Name: "accept-encoding", Value: "gzip", Kind: FieldDefault},
				{Name: "user-agent", Value: "okhttp/4.11.0", Kind: FieldDefault},
			},
			HPACK: HPACKPolicy{
				Huffman:      HuffmanShorter,
				IndexStatic:  StaticSpan(2, 7),
				Insert:       InsertRegular,
				MaxTableSize: 16384,
			},
			Writes: H2Writes{RequestWithPreface: true, HeadersWithBody: true, ControlRecords: true},
			// UpdateDivisor 2 is OkHttp's; a 4 MiB body inside a 16 MiB window needs no refill.
			GoAway: GoAwayPolicy{
				Drain:   DrainUntilNextRequest,
				OnError: ErrorGoAwayAndResets,
			},
		},
		Conn: ConnPolicy{
			IdleTimeout: 5 * time.Minute,
			Retry: RetryPolicy{
				H1Stale: Resend{Mode: RetryUnanswered},
				H2Stale: Resend{Mode: RetryUnanswered},
			},
		},
	}
}

// urllibHTTP is Python's urllib.request.urlopen: HTTP/1.1 over a new connection per request,
// closed after the response. http.client adds Accept-Encoding, Host and the body's length
// only when the caller set none, and urllib adds User-Agent the same way, so none is
// pinned. do_open sets headers["Connection"] = "close" over the caller's, which keeps the
// caller's place in the dict, and title-cases every header name it passes on. It sends a
// head and its body in two writes.
func urllibHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Case:      CaseTitle,
			BodyWrite: BodyApart,
			Headers: HeaderTemplate{
				{Name: "Accept-Encoding", Value: "identity", Kind: FieldDefault},
				{Name: "Content-Length", Kind: FieldComputed},
				{Name: "Transfer-Encoding", Kind: FieldComputed},
				{Name: "Host", Kind: FieldComputed},
				{Name: "User-Agent", Value: "Python-urllib/3.14", Kind: FieldDefault},
				{Kind: FieldCaller},
				{Name: "Connection", Value: "close", Kind: FieldDefault, OnCaller: CallerOverride},
			},
		},
	}
}

// http10 is a hand-written HTTP/1.0 client, as the lab's OpenSSL C client is: Host, the
// caller's headers, then Content-Length, and a new connection per request. Host and
// Content-Length are pinned, as such a client writes them in place whatever the caller sent.
// The lab's client wrote a head and its body as two records in one write.
func http10() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Version:   H1Version10,
			BodyWrite: BodyRecordApart,
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
			},
		},
	}
}

// The browser stacks are what a page's fetch() sends, same-origin, as the lab's Chrome
// and Firefox send it (drive.py): the request a site's own scripts make, and what an
// API client stands in for. A navigation differs in more than headers: Chrome sends
// weight 256 and Firefox 42 in place of 220 and 22, and both send their navigation
// Accept, Upgrade-Insecure-Requests, Sec-Fetch-User and "priority: u=0, i".
//
// Each template field the browser writes itself is pinned, so a caller's value for it
// (a different Accept-Language, say) goes where the browser puts its own. Referer,
// Origin and Content-Type are named caller fields: the page decides them, so the browser
// writes them in its place only when the request has them. The caller's own fields go
// where a script's fetch() headers go, in the caller's order; Chrome sorts a script's
// headers by name, Firefox keeps the script's order. Their names keep the caller's case,
// as a script's do on HTTP/1.1.
//
// The values that name the browser (User-Agent, sec-ch-ua) are those of the lab's
// browser, without headless Chrome's "Headless" prefix, and its platform is Linux, as
// the lab's is.

// chromeHTTP is Chrome 159's, on Linux.
//
// Chrome resends a refused stream on its connection, and resent a request whose
// connection dropped on a new one, a GET on port 8479 and a POST on 8481 and 8482
// (RetryUnanswered). On a PUSH_PROMISE (port 8475) or a control frame of the wrong size
// (8474) it writes GOAWAY with the error's code and a debug text of its own, and resends
// nothing. It drops a drained connection once its streams end, and closes its connections
// with no GOAWAY.
//
// It writes an HTTP/1 head and its body apart, and over h2 a POST's HEADERS and DATA
// apart. Under a 64 KiB HEADER_TABLE_SIZE (port 8480) it announced 65536; how far above
// that its encoder follows a server is unmeasured.
//
// It closed no idle connection, h1 or h2, within 400 s. Chromium has no idle timer: a
// request closes its pool's sockets idle past 300 s (used_idle_socket_timeout) before it
// looks for one, and an h2 session stays until the server ends it. IdleTimeout is that
// 300 s, which httpc applies on a timer. Its TCP keep-alive (kTCPKeepAliveSeconds, 45)
// probed first after 49 s idle and then every 46 s.
func chromeHTTP() HTTPStack {
	const (
		ua    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
		secUA = `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`
	)
	return HTTPStack{
		H1: H1Stack{
			BodyWrite: BodyApart,
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Name: "sec-ch-ua-platform", Value: `"Linux"`, Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "User-Agent", Value: ua, Kind: FieldDefault, Pin: true},
				{Name: "sec-ch-ua", Value: secUA, Kind: FieldDefault, Pin: true},
				{Name: "Content-Type", Kind: FieldCaller},
				{Name: "sec-ch-ua-mobile", Value: "?0", Kind: FieldDefault, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "Origin", Kind: FieldCaller},
				{Name: "Sec-Fetch-Site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Mode", Value: "cors", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "Referer", Kind: FieldCaller},
				{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
			},
		},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingHeaderTableSize, Value: 65536},
				{ID: SettingEnablePush, Value: 0},
				{ID: SettingInitialWindowSize, Value: 6291456},
				{ID: SettingMaxHeaderListSize, Value: 262144},
			},
			ConnWindowIncrement: 15663105,
			FirstStreamID:       1,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoAuthority, PseudoScheme, PseudoPath,
			},
			// fetch()'s HIGH priority, weight 220.
			Priority: &H2Priority{Exclusive: true, Weight: 219},
			Headers: HeaderTemplate{
				{Name: "content-length", Kind: FieldComputed, Pin: true},
				{Name: "sec-ch-ua-platform", Value: `"Linux"`, Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "user-agent", Value: ua, Kind: FieldDefault, Pin: true},
				{Name: "sec-ch-ua", Value: secUA, Kind: FieldDefault, Pin: true},
				{Name: "content-type", Kind: FieldCaller},
				{Name: "sec-ch-ua-mobile", Value: "?0", Kind: FieldDefault, Pin: true},
				{Name: "accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "origin", Kind: FieldCaller},
				{Name: "sec-fetch-site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-mode", Value: "cors", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "referer", Kind: FieldCaller},
				{Name: "accept-encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "accept-language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "priority", Value: "u=1, i", Kind: FieldDefault, Pin: true},
			},
			HPACK: HPACKPolicy{
				Huffman:      HuffmanShorter,
				IndexStatic:  StaticSpan(1, 61),
				Insert:       InsertRegular,
				MaxTableSize: 65536,
			},
			// UpdateDivisor 2 is Chrome's; it returns a stream's window as its reader
			// consumes it, so whether a 4 MiB body's refill beats END_STREAM is timing.
			GoAway: GoAwayPolicy{
				Drain:   DrainClose,
				OnError: ErrorGoAway,
				Overrides: []GoAwayOverride{
					{Cause: CauseFrameSize, Debug: "Framer error: 9 (INVALID_CONTROL_FRAME_SIZE)."},
					{Cause: CausePush, Debug: "PUSH_PROMISE received"},
				},
			},
		},
		Conn: ConnPolicy{
			IdleTimeout:  5 * time.Minute,
			TCPKeepAlive: 45 * time.Second,
			Retry: RetryPolicy{
				H1Stale: Resend{Mode: RetryUnanswered},
				H2Stale: Resend{Mode: RetryUnanswered},
			},
		},
	}
}

// firefoxHTTP is Firefox 161's, on Linux.
//
// Firefox starts at stream 3 and grows each stream's window to 12 MiB right after its
// HEADERS. It returns windows once 4 MiB of them are used (kMinimumToAck), a third of
// the 12 MiB it grants. Its HPACK encoder Huffman-codes every string, names a literal
// by the last table entry with that name (":path" is 5) and never indexes
// Authorization.
//
// On port 8479 it resent a GET whose connection dropped on a new connection, as Chrome
// did. It ends a drained connection once its streams end, writing its own GOAWAY even
// after the server's, and closes every connection with GOAWAY(NO_ERROR). On a control
// frame of the wrong size (port 8474) it writes GOAWAY(PROTOCOL_ERROR), and on a
// PUSH_PROMISE (8475) GOAWAY(INTERNAL_ERROR). It sent the push probe's GET on nine new
// connections after the first, network.http.request.max-attempts (10) in all.
// nsHttpTransaction restarts a request with no response byte that is safe, was not yet
// sent or went out on a reused connection; RetryIdempotent is the nearest mode, and its
// shared count over every cause is not modelled. On ports 8481 and 8482 it resent a POST
// whose reused connection dropped.
//
// Over h2 it writes each HEADERS with its stream's WINDOW_UPDATE in one record, and a
// POST's DATA apart; over HTTP/1 a head and its body together. Under a 64 KiB
// HEADER_TABLE_SIZE (port 8480) it announced 65536; above that is unmeasured.
//
// It treats idle connections by protocol. Over HTTP/1 it closed one idle for 115 s
// (network.http.keep-alive.timeout) with close_notify, and probed it with TCP keep-alive
// every 10 s from 10 s (network.http.tcp_keepalive.short_lived_idle_time; it switches to
// the long-lived 600 s after short_lived_time, 60 s, which is not modelled). Over h2 it
// sent PINGs at about 60 s and 119 s (network.http.http2.ping-threshold, 58 s), then
// GOAWAY(NO_ERROR) and close_notify at 170 s (network.http.http2.timeout), and no TCP
// keep-alive probe in 400 s (long_lived_idle_time, 600 s).
func firefoxHTTP() HTTPStack {
	const ua = "Mozilla/5.0 (X11; Linux x86_64; rv:161.0) Gecko/20100101 Firefox/161.0"
	return HTTPStack{
		H1: H1Stack{
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "User-Agent", Value: ua, Kind: FieldDefault, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "Referer", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Name: "Origin", Kind: FieldCaller},
				{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Mode", Value: "cors", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "Priority", Value: "u=4", Kind: FieldDefault, Pin: true},
			},
		},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingHeaderTableSize, Value: 65536},
				{ID: SettingEnablePush, Value: 0},
				{ID: SettingInitialWindowSize, Value: 131072},
				{ID: SettingMaxFrameSize, Value: 16384},
			},
			ConnWindowIncrement:   12517377,
			StreamWindowIncrement: 12451840,
			FirstStreamID:         3,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoPath, PseudoAuthority, PseudoScheme,
			},
			// fetch()'s weight 22.
			Priority: &H2Priority{Weight: 21},
			Headers: HeaderTemplate{
				{Name: "user-agent", Value: ua, Kind: FieldDefault, Pin: true},
				{Name: "accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "accept-language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "accept-encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "referer", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "content-length", Kind: FieldComputed, Pin: true},
				{Name: "origin", Kind: FieldCaller},
				{Name: "sec-fetch-dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-mode", Value: "cors", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "priority", Value: "u=4", Kind: FieldDefault, Pin: true},
				{Name: "te", Value: "trailers", Kind: FieldDefault, Pin: true},
			},
			HPACK: HPACKPolicy{
				Huffman:      HuffmanAlways,
				IndexStatic:  StaticSpan(1, 61),
				Insert:       InsertRegular,
				Never:        []string{"authorization"},
				MaxTableSize: 65536,
				Literal:      NameLast,
			},
			Flow: FlowPolicy{UpdateDivisor: 3},
			GoAway: GoAwayPolicy{
				Drain:   DrainClose,
				OnError: ErrorGoAway,
				OnClose: CloseGoAwayAlways,
				Overrides: []GoAwayOverride{
					{Cause: CauseFrameSize, Code: H2ProtocolError},
					{Cause: CausePush, Code: H2InternalError},
				},
			},
			Idle: &H2Idle{
				Timeout:      170 * time.Second,
				TCPKeepAlive: 10 * time.Minute,
				Ping:         58 * time.Second,
			},
		},
		Conn: ConnPolicy{
			IdleTimeout:  115 * time.Second,
			TCPKeepAlive: 10 * time.Second,
			Retry: RetryPolicy{
				H1Stale:   Resend{Mode: RetryUnanswered},
				H2Stale:   Resend{Mode: RetryUnanswered},
				ConnError: Resend{Mode: RetryIdempotent, Max: 9},
			},
		},
	}
}

var _namedHTTPStacks = []struct {
	name  string
	stack func() HTTPStack
}{
	{name: "dotnet", stack: dotNetHTTP},
	{name: "dotnet6", stack: dotNet6HTTP},
	{name: "okhttp4", stack: okHTTP4},
	{name: "urllib", stack: urllibHTTP},
	{name: "http10", stack: http10},
	{name: "chrome", stack: chromeHTTP},
	{name: "firefox", stack: firefoxHTTP},
}

func httpStackByName(name string) (HTTPStack, bool) {
	for _, n := range _namedHTTPStacks {
		if n.name == name {
			return n.stack(), true
		}
	}
	return HTTPStack{}, false
}

func httpStackName(s HTTPStack) (string, bool) {
	for _, n := range _namedHTTPStacks {
		if reflect.DeepEqual(n.stack(), s) {
			return n.name, true
		}
	}
	return "", false
}
