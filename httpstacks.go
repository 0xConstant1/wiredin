package wiredin

import (
	"math"
	"reflect"
	"slices"
	"strings"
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
// case aside), so the field appends, and parsing the caller's value respells it, whichever way
// the app set it. The other headers are respelled as HttpHeaders.Add and the typed properties
// do, which is how the *arr apps set theirs (Sonarr's ManagedHttpDispatcher); an app that uses
// TryAddWithoutValidation needs SpellingKept. Host is pinned: SocketsHttpHandler
// writes Host first even when the caller set it. .NET writes content headers (Content-Type)
// after the request headers, and Content-Length, pinned, last.
//
// Its HPACK encoder indexes only :method GET and POST, :path "/" and :scheme (static 2, 3,
// 4, 6 and 7); any other method or path is a literal named by entry 2 or 4.
//
// On port 8479 it resent a refused stream on the same connection but failed a request whose
// connection dropped with no response, so its HTTP/2 resends nothing stale. Its HTTP/1 does,
// from source: HttpConnection marks a request retryable when its first read finds the
// server closed the connection cleanly, reused or not, and the request has no content (or
// its Expect: 100-continue was not yet released); a reset or a failed write is final.
// HttpConnectionPool resends up to MaxConnectionFailureRetries (3) times, counting refused
// streams with the rest. On ports 8481 and 8482 it failed a POST whose reused connection
// dropped, over either protocol.
//
// It closes the socket over every broken rule of HTTP/2 but a server's ENABLE_PUSH, which it
// ignores (port 8483), and never writes GOAWAY.
//
// It holds a request's HEADERS for its body: HEADERS, DATA and the empty END_STREAM frame
// went out as one record (port 8470), also when the body came 500 ms late (8487). From
// source, Http2Connection flushes its 32 KiB buffer when it is full, the body ends, a window
// runs out or another frame asks for it.
//
// It closed connections idle since the start of their pool at 75 s, h1 and h2 alike, with
// a bare FIN: PooledConnectionIdleTimeout (1 min) is checked every quarter of it from the
// pool's start. It sent no TCP keep-alive probe in 400 s. That check also drops a pool with no
// connection that no request used since the one before, and with it what the origin refused:
// the lab's hellos had no ALPN 20 s after a refusal, and offered h2 again 100 s later (8476).
//
// A request with Expect: 100-continue sent its body 1 s after its head when the server did
// not answer (Expect100ContinueTimeout), over either protocol (8477, 8478), and at once after
// a 100 (8499). From source, a final response of 300 or above stops the body.
//
// On port 8491, whose windows are 0, the HEADERS of a POST waited with their DATA for a
// window. A request the server reset with HTTP_1_1_REQUIRED failed (8490).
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
			Writes:         H2Writes{HeadersWithBody: true, Data: DataBuffered},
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
			GoAway: GoAwayPolicy{
				Drain: DrainClose,
				Rules: []ErrorRule{
					{Cause: CausePushEnabled, Action: RuleIgnore},
					{Cause: CausePushSetting, Action: RuleIgnore},
					{Cause: CauseStreamWindow, Action: RuleFatal},
					{Cause: CauseStreamWindowIncrement, Action: RuleFatal},
				},
			},
			Refused: RefusalNoALPN,
		},
		Spelling:  SpellingDotNet,
		WebSocket: dotNetWebSocket(),
		Expect:    &ExpectPolicy{Timeout: time.Second, BodyOnSuccess: true},
		Conn: ConnPolicy{
			IdleTimeout: 75 * time.Second,
			ForgetAfter: 30 * time.Second,
			Retry: RetryPolicy{
				MaxAttempts: 4,
				H1Stale:     Resend{Mode: RetryNoBody, EOFOnly: true},
				H1New:       Resend{Mode: RetryNoBody, EOFOnly: true},
			},
		},
	}
}

// dotNet6HTTP is .NET 6's: .NET 10's without the WINDOW_UPDATE before each PING. The lab
// measured the same writes, idle close and resends.
func dotNet6HTTP() HTTPStack {
	s := dotNetHTTP()
	s.H2.Ping.CarryWindowUpdate = false
	s.Spelling = SpellingDotNet6
	return s
}

// okHTTP4 is OkHttp 4.11's, on the JDK.
//
// After the caller's headers BridgeInterceptor sets a body's Content-Type and its
// Content-Length or Transfer-Encoding, replacing the caller's with its own, so the framing
// fields are pinned and override the caller's. It then adds Host, Connection,
// Accept-Encoding and User-Agent, each only when the caller set none, so those are not.
//
// It resent a refused request once, on the same connection, and then closed that connection
// (port 8485): from source, RealConnection.trackFailure retires one that refused a second
// stream. On ports 8479, 8481 and 8482 OkHttp resent a request whose connection dropped on a new
// connection, a POST included, which is RetryUnanswered: its retry ignores the method. On
// port 8473 it closed the connection the server's GOAWAY drained only when the next request
// looked for one, and left the last one open until the process exited.
//
// Its Http2Writer flushes after the preface and each control frame, and a request's HEADERS
// with its body: the preface, SETTINGS, WINDOW_UPDATE and first request went out as four
// records in one write, a POST's HEADERS and DATA as one record, and GOAWAY and RST_STREAM as
// two writes (port 8483), which Nagle's algorithm sometimes joins (8474). A body leaves in
// 16 KiB frames (from source, Http2Stream's EMIT_BUFFER_SIZE), and the HEADERS of one that is
// slow wait for the first of them, the body's end or another write: on a new connection its
// SETTINGS ACK sent them (8487). Under a 64 KiB HEADER_TABLE_SIZE (port 8480) it announced its
// Hpack.Writer cap, 16384, and under one of 2^32-1 nothing (8492): it keeps the value as an
// int, in which that is the -1 it has for a setting never sent.
//
// It lets a server's ENABLE_PUSH 1, a CONTINUATION outside a block and a window past 2^31-1
// pass, and writes GOAWAY and RST_STREAM over every other broken rule (8483).
//
// ConnectionPool closed connections idle for its 5-minute keep-alive, at 300 s, by closing
// the socket: close_notify and no GOAWAY. From source, evictAll closes them the same way.
// It sent no TCP keep-alive probe in 400 s.
//
// A request with Expect: 100-continue sent its head alone and waited for the answer until its
// read timeout, over either protocol (8477, 8478). A stream the server reset closed its
// connection (8490), and on a reused one the request went out again on a new connection
// (8498).
func okHTTP4() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			// A failed exchange closes the raw socket (RealConnection.cancel).
			FailNoNotify: true,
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

				IgnoreMaxTableSize: true,
			},
			Writes: H2Writes{
				RequestWithPreface: true,
				HeadersWithBody:    true,
				Data:               DataFilled,
				ControlRecords:     true,
			},
			ResetRetires: true,
			// UpdateDivisor 2 is OkHttp's; a 4 MiB body inside a 16 MiB window needs no refill.
			GoAway: GoAwayPolicy{
				Drain:   DrainUntilNextRequest,
				OnError: ErrorGoAwayAndResets,
				// Http2Connection's reader ends with close(NO_ERROR, CANCEL).
				OnHangup: true,
				Rules: []ErrorRule{
					{Cause: CauseContinuation, Action: RuleIgnore},
					{Cause: CausePushEnabled, Action: RuleIgnore},
					{Cause: CauseConnWindow, Action: RuleIgnore},
					{Cause: CauseStreamWindow, Action: RuleIgnore},
					{Cause: CauseStreamWindowIncrement, Action: RuleFatal},
				},
			},
		},
		Expect:    &ExpectPolicy{},
		WebSocket: okHTTPWebSocket("okhttp/4.11.0"),
		Conn: ConnPolicy{
			IdleTimeout: 5 * time.Minute,
			Hangup:      HangupUnseen,
			Retry: RetryPolicy{
				H1Stale:      Resend{Mode: RetryUnanswered},
				H2Stale:      Resend{Mode: RetryUnanswered},
				H2Reset:      Resend{Mode: RetryUnanswered, ReusedOnly: true},
				RefusedMax:   1,
				RefusedLimit: 2,
			},
		},
	}
}

// okHTTP5 is OkHttp 5.5.1's, on Android's Conscrypt: OkHttp 4.11's but for its version, what
// it does with a refused request and how it closes a connection that ended.
//
// It resent a refused request only when the request had not opened its connection (ports 8479
// and 8485): from source, a request that did has no other route to try.
//
// After GOAWAY and RST_STREAM it closed without close_notify (8474, 8483, 8484): its
// Http2Connection.close cancels the raw socket where OkHttp 4's closes the TLS one. When the
// server hung up it closed with close_notify and no GOAWAY (8496).
func okHTTP5() HTTPStack {
	s := okHTTP4()
	for _, t := range []HeaderTemplate{s.H1.Headers, s.H2.Headers} {
		t[len(t)-1].Value = "okhttp/5.5.1"
	}
	s.WebSocket = okHTTPWebSocket("okhttp/5.5.1")
	s.H2.GoAway.ErrorNoNotify, s.H2.GoAway.OnHangup = true, false
	s.Conn.Retry.RefusedMax, s.Conn.Retry.RefusedReusedOnly = 0, true
	return s
}

// prowlarrHTTP is Prowlarr 3.1's to a Newznab indexer: .NET 10's with its own headers, and the
// trace context of the API call that made Prowlarr ask. A Cookie went out only with a request
// that followed a redirect which had set it, to another host too.
func prowlarrHTTP() HTTPStack {
	s := dotNetHTTP()
	s.WebSocket = nil
	own := func(name func(string) string) HeaderTemplate {
		return HeaderTemplate{
			{Name: name("User-Agent"), Value: "Prowlarr/3.1.0.5799 (alpine 3.24.4)", Kind: FieldDefault, Pin: true},
			{Name: name("Cookie"), Kind: FieldCaller},
			{
				Name: name("Accept"), Kind: FieldDefault, Pin: true,
				Value: "application/rss+xml, text/rss+xml, application/xml, text/xml",
			},
			{Kind: FieldCaller},
			{Name: name("Accept-Encoding"), Value: "gzip, br", Kind: FieldDefault, OnCaller: CallerAppend},
			{Name: "traceparent", Kind: FieldComputed, Pin: true},
			{Name: name("Content-Type"), Kind: FieldCaller},
			{Name: name("Content-Length"), Kind: FieldComputed, Pin: true},
		}
	}
	s.H1.Headers = append(HeaderTemplate{{Name: "Host", Kind: FieldComputed, Pin: true}},
		own(func(name string) string { return name })...)
	s.H2.Headers = own(strings.ToLower)
	return s
}

// nzbhydra2HTTP is NZBHydra2 9.4's to an indexer's API: OkHttp 4.11's with its own headers, a
// Content-Type on a GET among them.
func nzbhydra2HTTP() HTTPStack {
	return withOwnHeaders(okHTTP4(), HeaderTemplate{
		{Name: "Authorization", Kind: FieldCaller},
		{Name: "Accept", Value: "application/xml", Kind: FieldDefault, Pin: true},
		{Name: "User-Agent", Value: "NZBHydra2 9.4.0", Kind: FieldDefault, Pin: true},
		{Name: "Content-Type", Value: "application/xml", Kind: FieldDefault, Pin: true},
		{Kind: FieldCaller},
	})
}

// nzbhydra2NZBHTTP is NZBHydra2's when it downloads an NZB, with the user agent of its search
// settings.
func nzbhydra2NZBHTTP() HTTPStack {
	return withOwnHeaders(okHTTP4(), HeaderTemplate{
		{Name: "User-Agent", Value: "NZBHydra2", Kind: FieldDefault, Pin: true},
		{Kind: FieldCaller},
		{Name: "Content-Type", Kind: FieldCaller},
	})
}

// withOwnHeaders returns OkHttp's stack s for an app that sets own on its requests, in place of
// the caller's headers and of OkHttp's User-Agent. The apps open no WebSocket.
func withOwnHeaders(s HTTPStack, own HeaderTemplate) HTTPStack {
	s.WebSocket = nil
	replace := func(t HeaderTemplate, own HeaderTemplate) HeaderTemplate {
		rest := slices.DeleteFunc(slices.Clone(t), func(f TemplateField) bool {
			return f.Name == "" || strings.EqualFold(f.Name, "Content-Type") ||
				strings.EqualFold(f.Name, "User-Agent")
		})
		return slices.Concat(own, rest)
	}
	s.H1.Headers = replace(s.H1.Headers, own)
	lower := slices.Clone(own)
	for i := range lower {
		lower[i].Name = strings.ToLower(lower[i].Name)
	}
	s.H2.Headers = replace(s.H2.Headers, lower)
	return s
}

// nzbgetHTTP is NZBGet 26.3's own client, which fetches NZBs and feeds: an HTTP/1.0 request on a
// new connection, each line of its head written on its own.
func nzbgetHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Version:   H1Version10,
			HeadLines: true,
			Headers: HeaderTemplate{
				{Name: "User-Agent", Value: "nzbget/26.3", Kind: FieldDefault, Pin: true},
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Encoding", Value: "gzip", Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Name: "Connection", Value: "close", Kind: FieldDefault, Pin: true},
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

// sabnzbdHTTP is SABnzbd 5.2's when it fetches an NZB: urllib's with its own User-Agent and
// Accept-Encoding, and then the Authorization of a URL with a password.
func sabnzbdHTTP() HTTPStack {
	return urllibWith(HeaderTemplate{
		{Name: "User-Agent", Value: "SABnzbd/5.2.1", Kind: FieldDefault, Pin: true},
		{Name: "Accept-Encoding", Value: "gzip", Kind: FieldDefault, Pin: true},
		{Kind: FieldCaller},
	})
}

// sabnzbdRSSHTTP is SABnzbd's when it reads a feed, through Python's feedparser on urllib.
func sabnzbdRSSHTTP() HTTPStack {
	return urllibWith(HeaderTemplate{
		{Name: "User-Agent", Value: "SABnzbd/5.2.1", Kind: FieldDefault, Pin: true},
		{Name: "Accept-Encoding", Value: "gzip, deflate", Kind: FieldDefault, Pin: true},
		{Name: "Authorization", Kind: FieldCaller},
		{Name: "Accept", Value: "application/atom+xml,application/rdf+xml,application/rss+xml," +
			"application/x-netcdf,application/xml;q=0.9,text/xml;q=0.2,*/*;q=0.1", Kind: FieldDefault, Pin: true},
		{Kind: FieldCaller},
		{Name: "A-Im", Value: "feed", Kind: FieldDefault, Pin: true},
	})
}

// urllibWith returns urllib's stack for an app that sets own on its requests, in place of
// urllib's defaults and the caller's headers. urllib puts Host before what the app sets.
func urllibWith(own HeaderTemplate) HTTPStack {
	s := urllibHTTP()
	t := s.H1.Headers
	s.H1.Headers = slices.Concat(HeaderTemplate{
		{Name: "Content-Length", Kind: FieldComputed},
		{Name: "Transfer-Encoding", Kind: FieldComputed},
		{Name: "Host", Kind: FieldComputed, Pin: true},
	}, own, t[len(t)-1:])
	return s
}

// sabnzbdSearchHTTP is SABnzbd 5.2's search of an indexer, through Python's requests: a session
// per search, which reuses its connection for a redirect to the same host and closes it once the
// response is read. The app closed it 1 to 4 ms after the last response, so a connection stays
// idle for no longer.
func sabnzbdSearchHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			BodyWrite: BodyApart,
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "User-Agent", Value: "SABnzbd/5.2.1", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Encoding", Value: "gzip, deflate", Kind: FieldDefault, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed},
				{Name: "Transfer-Encoding", Kind: FieldComputed},
			},
		},
		Conn: ConnPolicy{IdleTimeout: 4 * time.Millisecond},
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

// curlHTTP is curl 8.23.0's, the command-line tool on nghttp2 1.70 and OpenSSL.
//
// curl writes Host, User-Agent (-A) and Accept, then the -H headers, then the body's length.
// Its first request shares the preface's record, a POST's DATA included. It opens streams
// with a 64 KiB window and raises each to 10 MiB as it first reads the connection for it,
// some 0.1 ms after the request, server frame or not (port 8471): nghttp2 and curl both
// send the difference, so it goes out twice.
//
// nghttp2's encoder indexes every field but the ones NoIndex lists, and announces its table
// size after each HEADER_TABLE_SIZE. It leaves a cookie under 20 bytes never-indexed and a
// field above three quarters of the table unindexed.
//
// It resent each refused stream on a connection of its own, six sends in all (port 8479),
// and closed the refusing one with its usual GOAWAY, but the sixth with a bare FIN, as it
// does after a connection error (8474, 8475). It resent a POST whose reused connection
// dropped (8481, 8482). From source, one counter (CONN_MAX_RETRIES, 5) covers both. A request
// reset with HTTP_1_1_REQUIRED went out again on a connection that offered http/1.1 alone, and
// a reused h2 connection closed (8490).
//
// nghttp2 names most broken rules in its GOAWAY's debug data (port 8483, 8484); "ENBLE" is its
// own spelling. After such an error it left the socket open for 1.001 s (8484), or until the server closed it
// or sent more, unless the frame was on its request's stream, and the request failed only
// then. From source, a transfer rests until the socket is readable or the 1 s of easy_transfer's
// poll pass, unless a response head, its end or a reset in the same read marked it to run, as
// on 8474.
//
// Over HTTP/1.1 a 2 MiB POST carried Expect: 100-continue and sent its body after 1 s without
// an answer (8477). From source, that goes for a body above 1 MiB or of unknown length, a
// final response of 300 or above stops the body, and after a 417 the request goes out again
// without the header. Over h2 a request whose body is slow starts with the body's first
// octets (8487).
//
// It has no idle timer: a request first closes every connection idle past 118 s
// (CURLOPT_MAXAGE_CONN's default) or opened more than 24 h ago (CURLOPT_MAXLIFETIME_CONN's),
// from source at most once a second. It closes with GOAWAY, whose debug data is "shutdown"
// with its NUL, and close_notify. The tool turns TCP keep-alive on at 60 s; the lab saw its
// probes 61 s apart.
func curlHTTP() HTTPStack {
	const ua = "curl/8.23.0"
	return HTTPStack{
		H1: H1Stack{
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "User-Agent", Value: ua, Kind: FieldDefault, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: FieldDefault},
				{Name: "Transfer-Encoding", Kind: FieldComputed},
				{Name: "Cookie", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed},
				{Name: "Expect", Kind: FieldComputed},
			},
		},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingMaxConcurrentStreams, Value: 100},
				{ID: SettingInitialWindowSize, Value: 65536},
				{ID: SettingEnablePush, Value: 0},
			},
			ConnWindowIncrement: 1048510465,
			StreamWindowSize:    10 << 20,
			FirstStreamID:       1,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoScheme, PseudoAuthority, PseudoPath,
			},
			Headers: HeaderTemplate{
				{Name: "user-agent", Value: ua, Kind: FieldDefault, Pin: true},
				{Name: "accept", Value: "*/*", Kind: FieldDefault},
				{Name: "cookie", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "content-length", Kind: FieldComputed},
			},
			HPACK: HPACKPolicy{
				Huffman:     HuffmanShorter,
				IndexStatic: StaticSpan(1, 61),
				Insert:      InsertAll,
				Never:       []string{"authorization"},
				NoIndex: []string{
					":path", "age", "content-length", "etag", "if-modified-since", "if-none-match",
					"location", "set-cookie",
				},
				AnnounceUnchanged: true,
				Literal:           NameFirst,
				NeverShortCookies: true,
				MaxEntryPercent:   75,
			},
			Writes: H2Writes{
				RequestWithPreface: true,
				HeadersWithBody:    true,
				BodyFirst:          true,
			},
			H1Required: H1FallbackReused,
			GoAway: GoAwayPolicy{
				Drain:         DrainClose,
				OnError:       ErrorGoAway,
				OnClose:       CloseGoAwayAlways,
				CloseDebug:    "shutdown\x00",
				ErrorNoNotify: true,
				ErrorLinger:   1001 * time.Millisecond,
				Rules: []ErrorRule{
					{Cause: CauseDataTooLarge, Debug: "too large frame size"},
					{Cause: CauseFrameTooLarge, Debug: "too large frame size"},
					{Cause: CauseDataStreamID, Debug: "DATA: stream_id == 0"},
					{Cause: CauseHeadersStreamID, Debug: "request HEADERS: stream_id == 0"},
					{Cause: CauseSettingsStreamID, Debug: "SETTINGS: stream_id != 0"},
					{Cause: CausePingStreamID, Debug: "PING: stream_id != 0"},
					{Cause: CauseWindowIncrement, Debug: "WINDOW_UPDATE: window_size_increment == 0"},
					{
						Cause:  CauseStreamWindowIncrement,
						Action: RuleFatal,
						Debug:  "WINDOW_UPDATE: window_size_increment == 0",
					},
					{Cause: CausePadding, Debug: "DATA: invalid padding"},
					{
						Cause: CauseHeaderBlock,
						Debug: "unexpected non-CONTINUATION frame or stream_id is invalid",
					},
					{Cause: CauseContinuation, Debug: "CONTINUATION: unexpected"},
					{Cause: CausePreface, Debug: "SETTINGS expected"},
					{Cause: CausePushEnabled, Debug: "SETTINGS: server attempted to enable push"},
					{Cause: CausePushSetting, Debug: "SETTINGS: invalid SETTINGS_ENBLE_PUSH"},
					{
						Cause: CauseWindowSetting,
						Debug: "SETTINGS: too large SETTINGS_INITIAL_WINDOW_SIZE",
					},
					{
						Cause: CauseFrameSizeSetting,
						Debug: "SETTINGS: invalid SETTINGS_MAX_FRAME_SIZE",
					},
					{
						Cause:  CauseStreamWindow,
						Action: RuleFatal,
						Debug:  "WINDOW_UPDATE: window size overflow",
					},
					{Cause: CausePush, Debug: "PUSH_PROMISE: push disabled"},
				},
			},
		},
		Expect: &ExpectPolicy{
			Timeout:       time.Second,
			Above:         1 << 20,
			BodyOnSuccess: true,
			Retry417:      true,
		},
		WebSocket: curlWebSocket(ua),
		Conn: ConnPolicy{
			IdleTimeout:    118 * time.Second,
			IdleCheck:      IdleOnRequest,
			IdleCheckEvery: time.Second,
			MaxAge:         24 * time.Hour,
			TCPKeepAlive:   time.Minute,
			Retry: RetryPolicy{
				MaxAttempts:  6,
				H1Stale:      Resend{Mode: RetryUnanswered},
				H2Stale:      Resend{Mode: RetryUnanswered},
				RefusedLimit: 1,
			},
		},
	}
}

// The browser stacks are what a page's fetch() sends, same-origin, as the lab's Chrome
// and Firefox send it (drive.py): the request a site's own scripts make, and what an
// API client stands in for. The -nav stacks are the same browsers opening a URL
// from their address bar, which differs in the header template and the stream's weight.
//
// Each template field the browser writes itself is pinned, so a caller's value for it
// (a different Accept-Language, say) goes where the browser puts its own. Referer, Origin,
// Cookie and Content-Type are named caller fields: the page decides them, so the browser
// writes them in its place only when the request has them. The caller's own fields go
// where a script's fetch() headers go, in the caller's order; Chrome sorts a script's
// headers by name, Firefox keeps the script's order. Their names keep the caller's case,
// as a script's do on HTTP/1.1.
//
// The values that name the browser (User-Agent, sec-ch-ua) are those of the lab's
// browser, without headless Chrome's "Headless" prefix, and its platform is Linux, as
// the lab's is. Edge, Safari and Chrome on Android were captured on devices
// (lab/capture-device.sh).
const (
	_chromeUA    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
	_chromeSecUA = `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`
	_firefoxUA   = "Mozilla/5.0 (X11; Linux x86_64; rv:161.0) Gecko/20100101 Firefox/161.0"
)

// chromeHTTP is Chrome 159's, on Linux.
//
// Chrome resends a refused stream on its connection, twice (port 8485), and resent a request
// whose connection dropped on a new one, a GET on port 8479 and a POST on 8481 and 8482
// (RetryUnanswered). Over a broken rule of HTTP/2 (8474, 8475, 8483) it writes GOAWAY with the
// error's code and a debug text of its own, and resends nothing. It ignores a SETTINGS value
// out of range, and a server that sends no SETTINGS at all (8484). It drops a drained
// connection once its streams end, and closes its connections with no GOAWAY.
//
// It writes an HTTP/1 head and its body apart, or together when both fit in 1400 octets (from
// source, and a form's POST on 8477), and over h2 a POST's HEADERS and DATA
// apart, and ends the HEADERS of an empty body's POST with END_STREAM. Its first request
// followed the preface by some 0.7 ms, or the server's SETTINGS if they came first (8471). It
// announced a HEADER_TABLE_SIZE of 2^32-1 as it came (8492). A request reset with
// HTTP_1_1_REQUIRED went out again on a connection that offered http/1.1 alone, as did every
// later one to the origin, and the h2 connection closed (8490).
//
// A request on a connection that had read nothing for 12 s was followed by a PING, and one 8 s
// later by none (8478). From source the threshold is 10 s
// (kDefaultConnectionAtRiskOfLossSeconds), and a PING unanswered for 10 s
// (kHungIntervalSeconds) ends the session with a GOAWAY that says "Failed ping.".
//
// It closed no idle connection, h1 or h2, within 400 s. Chromium has no idle timer: a
// request that no h2 session takes closes every socket of its proxy's pool idle for 300 s
// (used_idle_socket_timeout) before it looks for one, and an h2 session stays until the
// server ends it. Its TCP keep-alive (kTCPKeepAliveSeconds, 45)
// probed first after 49 s idle and then every 46 s.
func chromeHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			BodyWrite: BodyApart,
			MergeMax:  1400, // HttpStreamParser's kMaxMergedHeaderAndBodySize
			Headers: browserTemplate(HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Name: "sec-ch-ua-platform", Value: `"Linux"`, Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "User-Agent", Value: _chromeUA, Kind: FieldDefault, Pin: true},
				{Name: "sec-ch-ua", Value: _chromeSecUA, Kind: FieldDefault, Pin: true},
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
				{Name: "Cookie", Kind: FieldCaller},
			}),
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
			Priority:      &H2Priority{Exclusive: true, Weight: 219},
			PriorityChain: true,
			Headers: HeaderTemplate{
				{Name: "content-length", Kind: FieldComputed, Pin: true},
				{Name: "sec-ch-ua-platform", Value: `"Linux"`, Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "user-agent", Value: _chromeUA, Kind: FieldDefault, Pin: true},
				{Name: "sec-ch-ua", Value: _chromeSecUA, Kind: FieldDefault, Pin: true},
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
				{Name: "cookie", Kind: FieldCaller},
				{Name: "priority", Value: "u=1, i", Kind: FieldDefault, Pin: true},
			},
			SplitCookies: true,
			HPACK: HPACKPolicy{
				Huffman:      HuffmanShorter,
				IndexStatic:  StaticSpan(1, 61),
				Insert:       InsertRegular,
				MaxTableSize: math.MaxUint32,
			},
			Start:              StartSoon,
			EmptyBodyInHeaders: true,
			H1Required:         H1FallbackOrigin,
			// UpdateDivisor 2 is Chrome's; it returns a stream's window as its reader
			// consumes it, so whether a 4 MiB body's refill beats END_STREAM is timing.
			// SmallAfter is kDefaultTimeToBufferSmallWindowUpdates.
			Flow: FlowPolicy{SmallAfter: 5 * time.Second},
			GoAway: GoAwayPolicy{
				Drain:   DrainClose,
				OnError: ErrorGoAway,

				TooLargeResets: true, // port 8483, 15 of 16 runs

				Rules: []ErrorRule{
					{Cause: CauseFrameSize, Debug: "Framer error: 9 (INVALID_CONTROL_FRAME_SIZE)."},
					{Cause: CausePingSize, Debug: "Framer error: 9 (INVALID_CONTROL_FRAME_SIZE)."},
					{Cause: CauseDataTooLarge, Debug: "Framer error: 10 (OVERSIZED_PAYLOAD)."},
					{Cause: CauseFrameTooLarge, Debug: "Framer error: 3 (CONTROL_PAYLOAD_TOO_LARGE)."},
					{Cause: CauseDataStreamID, Debug: "Framer error: 1 (INVALID_STREAM_ID)."},
					{Cause: CauseHeadersStreamID, Debug: "Framer error: 1 (INVALID_STREAM_ID)."},
					{Cause: CauseSettingsStreamID, Debug: "Framer error: 1 (INVALID_STREAM_ID)."},
					{Cause: CausePingStreamID, Debug: "Framer error: 1 (INVALID_STREAM_ID)."},
					{Cause: CauseStreamWindowIncrement, Code: H2FlowControlError},
					{
						Cause: CauseWindowIncrement,
						Debug: "Received WINDOW_UPDATE with an invalid delta_window_size 0",
					},
					{Cause: CausePadding, Debug: "Framer error: 5 (INVALID_PADDING)."},
					{Cause: CauseHeaderBlock, Debug: "Framer error: 7 (UNEXPECTED_FRAME)."},
					{Cause: CauseContinuation, Debug: "Framer error: 7 (UNEXPECTED_FRAME)."},
					{Cause: CauseHPACKIndex, Debug: "Framer error: 19 (HPACK_INVALID_INDEX)."},
					{
						Cause: CauseHPACKTableSize,
						Debug: "Framer error: 23 " +
							"(HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING).",
					},
					{Cause: CauseHPACKTruncated, Debug: "Framer error: 24 (HPACK_TRUNCATED_BLOCK)."},
					{Cause: CausePreface, Action: RuleIgnore},
					{Cause: CausePushEnabled, Action: RuleIgnore},
					{Cause: CausePushSetting, Action: RuleIgnore},
					{Cause: CauseWindowSetting, Action: RuleIgnore},
					{Cause: CauseFrameSizeSetting, Action: RuleIgnore},
					{
						Cause: CauseConnWindow,
						Code:  H2ProtocolError,
						Debug: "Received WINDOW_UPDATE [delta: {delta}] for session overflows " +
							"session_send_window_size_ [current: {window}]",
					},
					{
						Cause: CauseConnData,
						Debug: "delta_window_size is {delta} in DecreaseRecvWindowSize, which is " +
							"larger than the receive window size of {window}",
					},
					{Cause: CausePush, Debug: "PUSH_PROMISE received"},
					{Cause: CausePingTimeout, Code: H2ProtocolError, Debug: "Failed ping."},
				},
			},
			Idle: &H2Idle{
				NoTimeout:    true,
				TCPKeepAlive: 45 * time.Second,
				RequestPing:  10 * time.Second,
				PingTimeout:  10 * time.Second,
			},
		},
		WebSocket: chromeWebSocket(),
		Conn: ConnPolicy{
			IdleTimeout:  5 * time.Minute,
			IdleCheck:    IdleOnSocketRequest,
			Hangup:       HangupReset,
			TCPKeepAlive: 45 * time.Second,
			Retry: RetryPolicy{
				H1Stale:    Resend{Mode: RetryUnanswered},
				H2Stale:    Resend{Mode: RetryUnanswered},
				RefusedMax: 2,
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
// Authorization or a cookie under 20 bytes. From source, nor does it index a field above
// half of the table.
//
// On port 8479 it resent a GET whose connection dropped on a new connection, as Chrome
// did. It ends a drained connection once its streams end, writing its own GOAWAY even
// after the server's, and closes every connection with GOAWAY(NO_ERROR). Over a broken rule
// of HTTP/2 (ports 8474, 8475, 8483) it writes GOAWAY with no text, and often a code other than
// the RFC's. It ignores a SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1, HEADERS on stream 0, and
// DATA 33 MiB past the connection's window (8489). To a server that sent no SETTINGS (8484) it
// wrote GOAWAY(PROTOCOL_ERROR) and sent the request again over HTTP/1.1, offering nothing
// else, as it did every request to the origin in the next 185 s, on another connection than
// that first one. A request reset with HTTP_1_1_REQUIRED went out again the same way, but the
// next one tried the h2 connection first (8490). It sent the push probe's GET on nine new
// connections after the first, network.http.request.max-attempts (10) in all, which one
// counter per request enforces over every cause. On ports 8481 and 8482 it resent a POST
// whose reused connection dropped.
//
// From source, nsHttpTransaction::Close restarts a request with no response byte when its
// method is safe, it was not yet sent, or its connection was reused. An h2 connection
// always counts as reused (nsHttpConnection::StartSpdy), so over h2 any method is resent,
// on a new connection too and after a RST_STREAM that is not an answer. Of the connection
// errors Firefox detects only the push leaves its streams a restartable error; the ones
// that set mGoAwayReason fail them (Http2Session::ShutdownStream).
//
// Over h2 it writes each HEADERS with its stream's WINDOW_UPDATE in one record, and a
// POST's DATA apart; over HTTP/1 a head and its body together. It announced a
// HEADER_TABLE_SIZE of 2^32-1 as it came (8492).
//
// It treats idle connections by protocol. Over HTTP/1 it closed one idle for 115 s
// (network.http.keep-alive.timeout) with close_notify, and probed it with TCP keep-alive
// every 10 s from 10 s to the close (network.http.tcp_keepalive.short_lived_idle_time). From
// source, it probes every 1 s once a probe goes unanswered
// (network.tcp.keepalive.retry_interval) and gives up 30 s after the last answer
// (network.tcp.user_timeout), as the lab saw with its server cut off.
// While a response took 130 s the probes stopped after 62 s (port 8493): from source, 66 s
// into a request (short_lived_time and a set of unanswered probes) it goes over to one every
// 600 s (long_lived_idle_time). Over h2 it sent PINGs at about 60 s and
// 119 s (network.http.http2.ping-threshold, 58 s), then GOAWAY(NO_ERROR) and close_notify
// at 170 s (network.http.http2.timeout), and no TCP keep-alive probe, which StartSpdy turns
// off. It gave up a PING unanswered for 8 s (network.http.http2.ping-timeout, port 8488) with
// GOAWAY(INTERNAL_ERROR).
func firefoxHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Headers: browserTemplate(HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Name: "User-Agent", Value: _firefoxUA, Kind: FieldDefault, Pin: true},
				{Name: "Accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "Referer", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Name: "Origin", Kind: FieldCaller},
				{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
				{Name: "Cookie", Kind: FieldCaller},
				{Name: "Sec-Fetch-Dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Mode", Value: "cors", Kind: FieldDefault, Pin: true},
				{Name: "Sec-Fetch-Site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "Priority", Value: "u=4", Kind: FieldDefault, Pin: true},
			}),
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
				{Name: "user-agent", Value: _firefoxUA, Kind: FieldDefault, Pin: true},
				{Name: "accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "accept-language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "accept-encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "referer", Kind: FieldCaller},
				{Kind: FieldCaller},
				{Name: "content-length", Kind: FieldComputed, Pin: true},
				{Name: "origin", Kind: FieldCaller},
				{Name: "cookie", Kind: FieldCaller},
				{Name: "sec-fetch-dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-mode", Value: "cors", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "priority", Value: "u=4", Kind: FieldDefault, Pin: true},
				{Name: "te", Value: "trailers", Kind: FieldDefault, Pin: true},
			},
			SplitCookies: true,
			HPACK: HPACKPolicy{
				Huffman:           HuffmanAlways,
				IndexStatic:       StaticSpan(1, 61),
				Insert:            InsertRegular,
				Never:             []string{"authorization"},
				MaxTableSize:      math.MaxUint32,
				Literal:           NameLast,
				NeverShortCookies: true,
				MaxEntryPercent:   50,
			},
			H1Required: H1FallbackRequest,
			Flow:       FlowPolicy{UpdateDivisor: 3},
			GoAway: GoAwayPolicy{
				Drain:    DrainClose,
				OnError:  ErrorGoAway,
				OnClose:  CloseGoAwayAlways,
				OnHangup: true,
				Rules: []ErrorRule{
					{Cause: CauseFrameSize, Code: H2ProtocolError},
					{Cause: CauseDataTooLarge, Code: H2ProtocolError},
					{Cause: CauseFrameTooLarge, Code: H2ProtocolError},
					{Cause: CauseHeadersStreamID, Action: RuleIgnore},
					{Cause: CauseContinuation, Code: H2InternalError},
					{Cause: CausePushEnabled, Action: RuleIgnore},
					{Cause: CausePushSetting, Action: RuleIgnore},
					{Cause: CauseWindowSetting, Action: RuleIgnore},
					{Cause: CauseConnData, Action: RuleIgnore},
					{Cause: CausePush, Code: H2InternalError},
				},
			},
			NoSettings: RefusalH1Only,
			Idle: &H2Idle{
				Timeout:     170 * time.Second,
				Ping:        58 * time.Second,
				PingTimeout: 8 * time.Second,
			},
		},
		WebSocket: firefoxWebSocket(),
		Conn: ConnPolicy{
			IdleTimeout:    115 * time.Second,
			Hangup:         HangupAtOnce,
			TCPKeepAlive:   10 * time.Second,
			ProbeInterval:  time.Second,
			TCPUserTimeout: 30 * time.Second,
			LongKeepAlive: &LongKeepAlive{
				After: 66 * time.Second,
				Idle:  10 * time.Minute,
			},
			Retry: RetryPolicy{
				MaxAttempts:     10,
				H1Stale:         Resend{Mode: RetryUnanswered},
				H2Stale:         Resend{Mode: RetryUnanswered},
				H1New:           Resend{Mode: RetrySafe},
				H2New:           Resend{Mode: RetryUnanswered},
				H2Reset:         Resend{Mode: RetryUnanswered},
				ConnError:       Resend{Mode: RetryUnanswered},
				ConnErrorCauses: []ConnErrorCause{CausePreface, CausePush},
			},
		},
	}
}

// chromeNavHTTP is Chrome's opening a URL from the address bar: weight 256 and a
// navigation's headers. Referer, Cookie and a form's Content-Length, Cache-Control,
// Content-Type and Origin are where a click on a link and a form's POST put them. A page's own
// navigations say Sec-Fetch-Site: same-origin, which the caller sets.
func chromeNavHTTP() HTTPStack {
	const accept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif," +
		"image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
	s := chromeHTTP()
	s.H1.Headers = browserTemplate(HeaderTemplate{
		{Name: "Host", Kind: FieldComputed, Pin: true},
		{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
		{Name: "Content-Length", Kind: FieldComputed, Pin: true},
		{Name: "Cache-Control", Kind: FieldCaller},
		{Name: "sec-ch-ua", Value: _chromeSecUA, Kind: FieldDefault, Pin: true},
		{Name: "sec-ch-ua-mobile", Value: "?0", Kind: FieldDefault, Pin: true},
		{Name: "sec-ch-ua-platform", Value: `"Linux"`, Kind: FieldDefault, Pin: true},
		{Name: "Upgrade-Insecure-Requests", Value: "1", Kind: FieldDefault, Pin: true},
		{Name: "Content-Type", Kind: FieldCaller},
		{Name: "User-Agent", Value: _chromeUA, Kind: FieldDefault, Pin: true},
		{Name: "Origin", Kind: FieldCaller},
		{Name: "Accept", Value: accept, Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-Site", Value: "none", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-Mode", Value: "navigate", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-User", Value: "?1", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-Dest", Value: "document", Kind: FieldDefault, Pin: true},
		{Name: "Referer", Kind: FieldCaller},
		{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
		{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
		{Name: "Cookie", Kind: FieldCaller},
		{Kind: FieldCaller},
	})
	s.H2.Headers = append(h2Template(s.H1.Headers),
		TemplateField{Name: "priority", Value: "u=0, i", Kind: FieldDefault, Pin: true})
	s.H2.Priority.Weight = 255
	// In all 13 of the lab's captures its first request left before the server's SETTINGS came.
	s.H2.Start = StartImmediately
	return s
}

// firefoxNavHTTP is Firefox's opening a URL from the address bar: weight 42 and a
// navigation's headers, with those of a link and a form where the lab's put them, as in
// chromeNavHTTP.
func firefoxNavHTTP() HTTPStack {
	s := firefoxHTTP()
	s.H1.Headers = browserTemplate(HeaderTemplate{
		{Name: "Host", Kind: FieldComputed, Pin: true},
		{Name: "User-Agent", Value: _firefoxUA, Kind: FieldDefault, Pin: true},
		{
			Name:  "Accept",
			Value: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			Kind:  FieldDefault, Pin: true,
		},
		{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
		{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
		{Name: "Content-Type", Kind: FieldCaller},
		{Name: "Content-Length", Kind: FieldComputed, Pin: true},
		{Name: "Origin", Kind: FieldCaller},
		{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
		{Name: "Referer", Kind: FieldCaller},
		{Name: "Cookie", Kind: FieldCaller},
		{Kind: FieldCaller},
		{Name: "Upgrade-Insecure-Requests", Value: "1", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-Dest", Value: "document", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-Mode", Value: "navigate", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-Site", Value: "none", Kind: FieldDefault, Pin: true},
		{Name: "Sec-Fetch-User", Value: "?1", Kind: FieldDefault, Pin: true},
		{Name: "Priority", Value: "u=0, i", Kind: FieldDefault, Pin: true},
	})
	s.H2.Headers = append(h2Template(s.H1.Headers),
		TemplateField{Name: "te", Value: "trailers", Kind: FieldDefault, Pin: true})
	s.H2.Priority.Weight = 41
	return s
}

const (
	_edgeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0"
	_edgeSecUA       = `"Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`
	_chromeAndroidUA = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"Chrome/159.0.0.0 Mobile Safari/537.36"
	_safariUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 " +
		"(KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1"
)

// edgeHTTP is Edge 159's, on Windows: Chrome's under Edge's name. On every port of the HTTP
// probe it did what Chrome did, TCP keep-alive probes after 45 s and every 45 s included.
func edgeHTTP() HTTPStack { return asEdge(chromeHTTP()) }

// edgeNavHTTP is Edge's opening a URL, which accepts no image/jxl.
func edgeNavHTTP() HTTPStack {
	return withValues(asEdge(chromeNavHTTP()), map[string]string{
		"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp," +
			"image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
	})
}

func asEdge(s HTTPStack) HTTPStack {
	return withValues(s, map[string]string{
		"user-agent":         _edgeUA,
		"sec-ch-ua":          _edgeSecUA,
		"sec-ch-ua-platform": `"Windows"`,
	})
}

// chromeAndroidHTTP is Chrome 159's on Android, which did what desktop Chrome did but for TCP
// keep-alive probes: it sent none in 330 s, after which it used the connection again.
func chromeAndroidHTTP() HTTPStack { return asChromeAndroid(chromeHTTP()) }

func chromeAndroidNavHTTP() HTTPStack { return asChromeAndroid(chromeNavHTTP()) }

func asChromeAndroid(s HTTPStack) HTTPStack {
	s.Conn.TCPKeepAlive, s.H2.Idle.TCPKeepAlive = 0, 0
	return withValues(s, map[string]string{
		"user-agent":         _chromeAndroidUA,
		"sec-ch-ua-mobile":   "?1",
		"sec-ch-ua-platform": `"Android"`,
	})
}

// withValues gives s's template fields the values of their lowercase names. s must share no
// template with another stack.
func withValues(s HTTPStack, values map[string]string) HTTPStack {
	templates := []HeaderTemplate{s.H1.Headers, s.H1.BodyHeaders, s.H2.Headers, s.H2.BodyHeaders}
	if w := s.WebSocket; w != nil {
		templates = append(templates, w.Headers, w.RedirectHeaders, w.PlainRedirectHeaders, w.H2.Headers)
	}
	for _, t := range templates {
		for i, f := range t {
			if v, ok := values[strings.ToLower(f.Name)]; ok {
				t[i].Value = v
			}
		}
	}
	return s
}

// safariHTTP is Safari 27.2's, on iOS.
//
// Apple's HTTP/2 is nghttp2's: its HPACK encoder, and its GOAWAY debug texts for most broken
// rules (ports 8483 and 8484), are curl's. The frames nghttp2 lets pass, SETTINGS and PING on a
// stream, a WINDOW_UPDATE of 0 or past 2^31-1 for a stream and a PUSH_PROMISE, it answered with
// RST_STREAM(NO_ERROR) and GOAWAY(NO_ERROR) (RuleCancel).
//
// It writes the preface with the first request, a POST's HEADERS and DATA in one record over
// h2, and head and body apart over HTTP/1. Its headers leave in the order of a CoreFoundation
// dictionary, but for the ones its network library adds last (TemplateField.Hashed): CFString's
// hash and the dictionary's sizes gave all five orders the captures hold, with 5 to 15 headers.
// Over HTTP/1 a name WebKit knows goes out in WebKit's case, as Authorization and Cache-Control
// did, and another in the script's (8477).
//
// It sent a request four times in all when the server refused its stream (8485, on the same
// connection), pushed (8475) or sent no SETTINGS (8484), a new connection each. It resent a GET
// whose reused connection dropped (8479, and 8482 over HTTP/1) or whose stream was reset (8498),
// and no POST (8481, 8482). A request reset with HTTP_1_1_REQUIRED went out again over HTTP/1.1,
// and the next one tried h2 first (8490). The h2 connection then stayed open past its idle
// timeout and sent PINGs, every 2 s when that request was its only one, and every 45 s when
// others got a response (8471). Six without an answer ended them (8488).
//
// It returned a stream's window every 31 full DATA frames, so after 491521 to 507895 octets, and
// the connection's at half of it (8470, 8489). It reset an idle connection after 29 s over
// HTTP/1 and 240 s over h2, with no GOAWAY or close_notify. It closed with a close_notify and a
// FIN after a response that said Connection: close, and with no close_notify when the server
// ended an idle connection (8497); that a FIN and not a reset followed there is a guess, as the
// capture went through a proxy that ends TCP. It sent no TCP keep-alive probes.
func safariHTTP() HTTPStack {
	h1, h1Body := safariTemplates("*/*", "empty", "cors", "same-origin", "u=3, i")
	return HTTPStack{
		H1: H1Stack{
			Headers: h1, BodyHeaders: h1Body, Case: CaseTemplate, BodyWrite: BodyApart,
			LastNotifies: true,
		},
		H2: &H2Stack{
			Settings: []H2Setting{
				{ID: SettingEnablePush, Value: 0},
				{ID: SettingMaxConcurrentStreams, Value: 100},
				{ID: SettingInitialWindowSize, Value: 2097152},
				{ID: SettingNoRFC7540Priorities, Value: 1},
			},
			ConnWindowIncrement: 10420225,
			FirstStreamID:       1,
			PseudoOrder: [4]PseudoHeader{
				PseudoMethod, PseudoScheme, PseudoAuthority, PseudoPath,
			},
			Headers:      h2Template(h1),
			BodyHeaders:  h2Template(h1Body),
			SplitCookies: true,
			HPACK: HPACKPolicy{
				Huffman:     HuffmanShorter,
				IndexStatic: StaticSpan(1, 61),
				Insert:      InsertAll,
				Never:       []string{"authorization"},
				NoIndex: []string{
					":path", "age", "content-length", "etag", "if-modified-since", "if-none-match",
					"location", "set-cookie",
				},
				AnnounceUnchanged: true,
				Literal:           NameFirst,
				NeverShortCookies: true,
				MaxEntryPercent:   75,
			},
			Writes:             H2Writes{RequestWithPreface: true, HeadersWithBody: true},
			EmptyBodyInHeaders: true,
			H1Required:         H1FallbackRequest,
			Flow:               FlowPolicy{StreamUpdate: 500_000},
			GoAway: GoAwayPolicy{
				Drain:   DrainClose,
				OnError: ErrorGoAway,
				Rules: []ErrorRule{
					{Cause: CauseDataTooLarge, Debug: "too large frame size"},
					{Cause: CauseFrameTooLarge, Debug: "too large frame size"},
					{Cause: CauseDataStreamID, Debug: "DATA: stream_id == 0"},
					{Cause: CauseHeadersStreamID, Debug: "request HEADERS: stream_id == 0"},
					{Cause: CauseSettingsStreamID, Action: RuleCancel},
					{Cause: CausePingStreamID, Action: RuleCancel},
					{Cause: CauseWindowIncrement, Debug: "WINDOW_UPDATE: window_size_increment == 0"},
					{Cause: CauseStreamWindowIncrement, Action: RuleCancel},
					{Cause: CausePadding, Debug: "DATA: invalid padding"},
					{
						Cause: CauseHeaderBlock,
						Debug: "unexpected non-CONTINUATION frame or stream_id is invalid",
					},
					{Cause: CauseContinuation, Debug: "CONTINUATION: unexpected"},
					{Cause: CausePreface, Debug: "SETTINGS expected"},
					{Cause: CausePushEnabled, Debug: "SETTINGS: server attempted to enable push"},
					{Cause: CausePushSetting, Debug: "SETTINGS: invalid SETTINGS_ENBLE_PUSH"},
					{
						Cause: CauseWindowSetting,
						Debug: "SETTINGS: too large SETTINGS_INITIAL_WINDOW_SIZE",
					},
					{
						Cause: CauseFrameSizeSetting,
						Debug: "SETTINGS: invalid SETTINGS_MAX_FRAME_SIZE",
					},
					{Cause: CauseStreamWindow, Action: RuleCancel},
					{Cause: CausePush, Action: RuleCancel},
				},
			},
			Idle: &H2Idle{
				Timeout: 240 * time.Second,
				H1Required: &H1RequiredPing{
					Unused: 2 * time.Second, Used: 45 * time.Second, MaxUnanswered: 6,
				},
			},
		},
		Conn: ConnPolicy{
			IdleTimeout: 29 * time.Second,
			Hangup:      HangupAtOnce,
			CloseResets: true,
			Retry: RetryPolicy{
				MaxAttempts:     4,
				H1Stale:         Resend{Mode: RetrySafe},
				H2Stale:         Resend{Mode: RetrySafe},
				H2Reset:         Resend{Mode: RetrySafe},
				ConnError:       Resend{Mode: RetrySafe},
				ConnErrorCauses: []ConnErrorCause{CausePreface, CausePush},
			},
		},
		WebSocket: safariWebSocket(),
	}
}

// safariNavHTTP is Safari's opening a URL from the address bar. A page's own navigations say
// Sec-Fetch-Site: same-origin, which the caller sets.
func safariNavHTTP() HTTPStack {
	const accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	s := safariHTTP()
	s.H1.Headers, s.H1.BodyHeaders = safariTemplates(accept, "document", "navigate", "none",
		"u=0, i")
	s.H2.Headers, s.H2.BodyHeaders = h2Template(s.H1.Headers), h2Template(s.H1.BodyHeaders)
	return s
}

// safariTemplates returns the HTTP/1 templates of a request without a body and of one with. The
// order of the hashed entries is one that gives every order the captures hold, which no single one
// does for both.
func safariTemplates(accept, dest, mode, site, priority string) (headers, body HeaderTemplate) {
	var (
		fetchDest = TemplateField{Name: "Sec-Fetch-Dest", Value: dest, Kind: FieldDefault, Pin: true}
		fetchSite = TemplateField{Name: "Sec-Fetch-Site", Value: site, Kind: FieldDefault, Pin: true}
		fetchMode = TemplateField{Name: "Sec-Fetch-Mode", Value: mode, Kind: FieldDefault, Pin: true}
		ua        = TemplateField{Name: "User-Agent", Value: _safariUA, Kind: FieldDefault, Pin: true}
		accepts   = TemplateField{Name: "Accept", Value: accept, Kind: FieldDefault, Pin: true}
		host      = TemplateField{Name: "Host", Kind: FieldComputed, Pin: true}
		referer   = TemplateField{Name: "Referer", Kind: FieldCaller}
		origin    = TemplateField{Name: "Origin", Kind: FieldCaller}
		length    = TemplateField{Name: "Content-Length", Kind: FieldComputed, Pin: true}
	)
	// The caller's, the names WebKit spells itself among them.
	script := HeaderTemplate{{Kind: FieldCaller}}
	for _, name := range []string{
		"Authorization", "Cache-Control", "Content-Type", "If-Match", "If-Modified-Since",
		"If-None-Match", "If-Range", "If-Unmodified-Since", "Last-Event-ID", "Pragma", "Range",
	} {
		script = append(script, TemplateField{Name: name, Kind: FieldCaller})
	}
	last := HeaderTemplate{
		{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
		{Name: "Priority", Value: priority, Kind: FieldDefault, Pin: true},
		{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
		{Name: "Cookie", Kind: FieldCaller},
		{Name: "Connection", Value: "keep-alive", Kind: FieldDefault, Pin: true},
	}
	template := func(own ...TemplateField) HeaderTemplate {
		hashed := slices.Concat(script, own)
		for i := range hashed {
			hashed[i].Hashed = true
		}
		return browserTemplate(slices.Concat(HeaderTemplate{host}, hashed, last))
	}
	return template(origin, fetchDest, referer, fetchSite, fetchMode, ua, accepts, length),
		template(accepts, origin, fetchDest, ua, referer, fetchSite, fetchMode, length)
}

// browserTemplate marks what the browsers send over TLS alone: to a host other than this machine,
// Chrome, Firefox and Safari left Sec-Fetch-*, and Chrome sec-ch-ua*, out of what they sent over
// http and ws, and offered only gzip and deflate.
func browserTemplate(t HeaderTemplate) HeaderTemplate {
	for i, f := range t {
		name := strings.ToLower(f.Name)
		switch {
		case strings.HasPrefix(name, "sec-fetch-"), strings.HasPrefix(name, "sec-ch-ua"):
			t[i].Secure = true
		case name == "accept-encoding":
			t[i].Plain = "gzip, deflate"
		}
	}
	return t
}

// h2Template is an HTTP/1 template's fields in lowercase, without Host and Connection.
func h2Template(h1 HeaderTemplate) HeaderTemplate {
	var out HeaderTemplate
	for _, f := range h1 {
		f.Name, f.Secure, f.Plain = strings.ToLower(f.Name), false, "" // always over TLS
		if f.Name != "host" && f.Name != "connection" {
			out = append(out, f)
		}
	}
	return out
}

var _namedHTTPStacks = []struct {
	name  string
	stack func() HTTPStack
}{
	{name: "dotnet", stack: dotNetHTTP},
	{name: "dotnet6", stack: dotNet6HTTP},
	{name: "okhttp4", stack: okHTTP4},
	{name: "okhttp5", stack: okHTTP5},
	{name: "urllib", stack: urllibHTTP},
	{name: "http10", stack: http10},
	{name: "chrome", stack: chromeHTTP},
	{name: "firefox", stack: firefoxHTTP},
	{name: "chrome-nav", stack: chromeNavHTTP},
	{name: "firefox-nav", stack: firefoxNavHTTP},
	{name: "curl", stack: curlHTTP},
	{name: "prowlarr", stack: prowlarrHTTP},
	{name: "nzbhydra2", stack: nzbhydra2HTTP},
	{name: "nzbhydra2-nzb", stack: nzbhydra2NZBHTTP},
	{name: "nzbget", stack: nzbgetHTTP},
	{name: "sabnzbd", stack: sabnzbdHTTP},
	{name: "sabnzbd-rss", stack: sabnzbdRSSHTTP},
	{name: "sabnzbd-search", stack: sabnzbdSearchHTTP},
	{name: "edge", stack: edgeHTTP},
	{name: "edge-nav", stack: edgeNavHTTP},
	{name: "chrome-android", stack: chromeAndroidHTTP},
	{name: "chrome-android-nav", stack: chromeAndroidNavHTTP},
	{name: "safari", stack: safariHTTP},
	{name: "safari-nav", stack: safariNavHTTP},
}

// HTTPStackByName returns the built-in HTTP stack a profile's JSON calls name, for a caller
// to assign to Profile.HTTP: "chrome-nav" and the other -nav stacks send navigations where
// the browser presets' own stacks send fetch() requests.
func HTTPStackByName(name string) (HTTPStack, bool) {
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
