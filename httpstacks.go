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
// and the *arr apps it stands for configure it; .NET itself sends none. Host is pinned:
// SocketsHttpHandler writes Host first even when the caller set it. .NET writes content
// headers (Content-Type) after the request headers, and Content-Length, pinned, last.
//
// On port 8479 it resent a refused stream on the same connection but failed a request whose
// connection dropped with no response, so Retry is RetryNone; its HTTP/1 stale-connection
// retry is unmeasured and has no field of its own.
func dotNetHTTP() HTTPStack {
	return HTTPStack{
		H1: H1Stack{
			Headers: HeaderTemplate{
				{Name: "Host", Kind: FieldComputed, Pin: true},
				{Kind: FieldCaller},
				{Name: "Accept-Encoding", Value: "gzip, br", Kind: FieldDefault},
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
				{Name: "accept-encoding", Value: "gzip, br", Kind: FieldDefault},
				{Name: "content-type", Kind: FieldCaller},
				{Name: "content-length", Kind: FieldComputed, Pin: true},
			},
			HPACK: HPACKPolicy{
				Huffman:     HuffmanNever,
				IndexStatic: StaticRange{First: 1, Last: 14},
				Insert:      InsertNone,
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
		Conn: ConnPolicy{IdleTimeout: time.Minute},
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
// After the caller's headers BridgeInterceptor sets a body's Content-Type and length,
// replacing the caller's, so the length is pinned. It then adds Host, Connection,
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
				{Name: "Content-Length", Kind: FieldComputed, Pin: true},
				{Name: "Transfer-Encoding", Kind: FieldComputed, Pin: true},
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
				{Name: "content-length", Kind: FieldComputed, Pin: true},
				{Name: "accept-encoding", Value: "gzip", Kind: FieldDefault},
				{Name: "user-agent", Value: "okhttp/4.11.0", Kind: FieldDefault},
			},
			HPACK: HPACKPolicy{
				Huffman:     HuffmanShorter,
				IndexStatic: StaticRange{First: 2, Last: 7},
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
		Conn: ConnPolicy{IdleTimeout: 5 * time.Minute, Retry: RetryUnanswered},
	}
}

// urllibHTTP is Python's urllib.request.urlopen: HTTP/1.1 over a new connection per request,
// closed after the response. http.client adds Accept-Encoding, Host and the body's length
// only when the caller set none, and urllib adds User-Agent the same way, so none is
// pinned. do_open title-cases every header name it passes on.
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
				{Name: "Connection", Value: "close", Kind: FieldDefault},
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

var _namedHTTPStacks = []struct {
	name  string
	stack func() HTTPStack
}{
	{name: "dotnet", stack: dotNetHTTP},
	{name: "dotnet6", stack: dotNet6HTTP},
	{name: "okhttp4", stack: okHTTP4},
	{name: "urllib", stack: urllibHTTP},
	{name: "http10", stack: http10},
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
