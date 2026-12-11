package wiredin

import (
	"reflect"
	"time"
)

// The built-in HTTP stacks hold what the conformance lab measured (conformance/golden/<client>/
// http). The lab has not yet measured idle timeouts and TCP keep-alive (port 8478 is
// skipped) or socket write grouping (the pcap is unread), so those fields hold the library's
// documented default, or the zero value where the library documents none.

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
// up to MaxConnectionFailureRetries (3) times, whatever its method.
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
		// PooledConnectionIdleTimeout's default, unmeasured.
		Conn: ConnPolicy{
			IdleTimeout: time.Minute,
			Retry:       RetryPolicy{H1Stale: Resend{Mode: RetryNoBody, Max: 3}},
		},
	}
}

// dotNet6HTTP is .NET 6's: .NET 10's without the WINDOW_UPDATE before each PING.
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
// On port 8479 OkHttp resent a request whose connection dropped on a new connection, which
// is RetryUnanswered: its retry ignores the method. On port 8473 it closed the connection the
// server's GOAWAY drained only when the next request looked for one, and left the last one
// open until the process exited.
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
				Huffman:     HuffmanShorter,
				IndexStatic: StaticSpan(2, 7),
				Insert:      InsertRegular,
				// Hpack.Writer's SETTINGS_HEADER_TABLE_SIZE_LIMIT, unmeasured.
				MaxTableSize: 16384,
			},
			// UpdateDivisor 2 is OkHttp's; a 4 MiB body inside a 16 MiB window needs no refill.
			GoAway: GoAwayPolicy{
				Drain:   DrainUntilNextRequest,
				OnError: ErrorGoAwayAndResets,
				// Http2Connection.close's GOAWAY(NO_ERROR), unmeasured.
				OnClose: CloseGoAway,
			},
		},
		// ConnectionPool's default keep-alive, unmeasured.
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
// caller's place in the dict, and title-cases every header name it passes on.
func urllibHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Case: CaseTitle,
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
func http10() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Version: H1Version10,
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
// the lab's is. The idle timeout and TCP keep-alive are each browser's documented
// default, unmeasured.

// chromeHTTP is Chrome 159's, on Linux.
//
// Chrome resends a refused stream on its connection, and on port 8479 resent a GET
// whose connection dropped on a new one (RetryUnanswered; whether it resends a POST
// is unmeasured). On a PUSH_PROMISE (port 8475) or a control frame of the wrong size
// (8474) it writes GOAWAY with the error's code and a debug text of its own, and resends
// nothing. It drops a drained connection once its streams end, and closes its connections
// with no GOAWAY.
func chromeHTTP() HTTPStack {
	const (
		ua    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
		secUA = `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`
	)
	return HTTPStack{
		H1: H1Stack{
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
			// The encoder's own cap is unmeasured: the lab's server offers no more than 4096.
			HPACK: HPACKPolicy{
				Huffman:     HuffmanShorter,
				IndexStatic: StaticSpan(1, 61),
				Insert:      InsertRegular,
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
		// kUsedIdleSocketTimeout and kTCPKeepAliveSeconds in net/socket.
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
// shared count over every cause is not modelled.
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
				Huffman:     HuffmanAlways,
				IndexStatic: StaticSpan(1, 61),
				Insert:      InsertRegular,
				Never:       []string{"authorization"},
				Literal:     NameLast,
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
		},
		// network.http.keep-alive.timeout and network.tcp.keepalive.idle_time.
		Conn: ConnPolicy{
			IdleTimeout:  115 * time.Second,
			TCPKeepAlive: 10 * time.Minute,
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
