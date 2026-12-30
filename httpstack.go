package wiredin

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HTTPStack is how a client speaks HTTP over its connections. Like Stack, its zero value is
// a documented default and built-ins hold what conformance measured.
type HTTPStack struct {
	H1   H1Stack
	H2   *H2Stack // nil: never speaks h2, and the hello must not offer it
	Conn ConnPolicy
	// Expect is how the client waits for a 100 (Continue); nil sends every body at once, as
	// urllib and the browsers do.
	Expect *ExpectPolicy
	// WebSocket is how the client opens WebSockets; nil: it has none.
	WebSocket *WebSocketStack
	// Spelling is how the client's library writes the headers its app adds, before the
	// protocol's template places them.
	Spelling HeaderSpelling
}

// HeaderSpelling is what a client's library makes of the headers its app adds.
type HeaderSpelling int

const (
	SpellingKept HeaderSpelling = iota // names and values go out as the app gave them
	// SpellingDotNet writes them as .NET 10 does after HttpHeaders.Add or ParseAdd. A header
	// .NET knows takes .NET's name for it, and its value is parsed and written back: "a,b" as
	// "a, b", ";q=0.50" as "; q=0.5", Cache-Control's directives in .NET's order, a URL in its
	// escaped form. Repeats of a header become one field. A value .NET would refuse goes out as
	// given. An app that uses TryAddWithoutValidation needs SpellingKept.
	SpellingDotNet
	// SpellingDotNet6 is SpellingDotNet as .NET 6 does it, which joins Cookie headers with a
	// comma.
	SpellingDotNet6
)

// ExpectPolicy is how a request that carries Expect: 100-continue and a body waits, over
// either protocol. Its head goes out alone, and the body after the server's 100. A final
// response that comes first ends the request without the body: over HTTP/1 the connection
// then closes after the response, and over HTTP/2 the stream ends in an empty DATA frame.
type ExpectPolicy struct {
	// Timeout sends the body after this long without an answer; 0 waits for one (OkHttp).
	Timeout time.Duration
	// Above adds Expect: 100-continue to an HTTP/1.1 request whose body is longer than this
	// many octets or of unknown length, unless the caller sent an Expect of its own (curl);
	// 0 adds none.
	Above int64
	// BodyOnSuccess sends the body after a final response below 300 too (.NET, curl).
	BodyOnSuccess bool
	// Retry417 sends a request to which Above added the header again without it, on a new
	// connection, after a 417 (Expectation Failed) (curl).
	Retry417 bool
}

// ConnPolicy is how the client keeps and reuses connections.
type ConnPolicy struct {
	IdleTimeout time.Duration // 0 keeps none idle: every request dials, as urllib
	IdleCheck   IdleCheck     // when a connection idle past IdleTimeout closes
	// IdleCheckEvery has IdleOnRequest check at most once in this long (curl); 0 checks at
	// every request.
	IdleCheckEvery time.Duration
	// Hangup is what happens to an idle HTTP/1 connection the server closed.
	Hangup Hangup
	// CloseResets has a connection the client ends of its own accord, idle for too long or
	// closed by the caller, end in a TCP reset in place of a FIN (Safari).
	CloseResets bool
	// MaxAge closes a connection this old in place of using it again, at the same checks as
	// IdleTimeout and once no request is on it (curl); 0 has no limit.
	MaxAge time.Duration
	// ForgetAfter forgets that an origin refused h2 once no request went to it for this long
	// and no connection to it is left (.NET); 0 never does.
	ForgetAfter  time.Duration
	TCPKeepAlive time.Duration // 0 sends no probes, as .NET, the JDK and Python
	// ProbeInterval is the time between TCP keep-alive probes the server leaves unanswered,
	// LongKeepAlive's included; 0 is the time before the first.
	ProbeInterval time.Duration
	// TCPUserTimeout is Linux's TCP_USER_TIMEOUT: how long octets or keep-alive probes may go
	// unacknowledged before the connection ends with a reset (Firefox: 30 s); 0 leaves that to
	// the kernel, and other systems ignore it.
	TCPUserTimeout time.Duration
	// LongKeepAlive slows the probes of an HTTP/1 connection whose request takes long
	// (Firefox); nil keeps TCPKeepAlive.
	LongKeepAlive *LongKeepAlive
	Retry         RetryPolicy
}

// LongKeepAlive has an HTTP/1 connection send its TCP keep-alive probes every Idle in place
// of ConnPolicy.TCPKeepAlive once a request has been on it for After, until the next one.
type LongKeepAlive struct {
	After time.Duration
	Idle  time.Duration
}

// IdleCheck is when the client closes the connections idle past their timeout.
type IdleCheck int

const (
	IdleOnTimer IdleCheck = iota // once the timeout passes
	// IdleOnSocketRequest closes them when a request that no open h2 connection takes looks
	// for a connection: every idle one that goes through the request's proxy, or every
	// direct one, whatever its origin (Chrome's socket pools).
	IdleOnSocketRequest
	// IdleOnRequest closes every idle one when any request starts (curl).
	IdleOnRequest
)

// Hangup is what the client does about an idle HTTP/1 connection the server closed.
type Hangup int

const (
	// HangupOnRequest closes it when the next request looks at it, which then goes elsewhere.
	HangupOnRequest Hangup = iota
	HangupAtOnce           // closes it as the server does (Firefox)
	// HangupReset resets it, as a close with the server's last octets unread does, at the
	// checks of IdleOnSocketRequest (Chrome).
	HangupReset
	// HangupUnseen sends the next request on it, whose failure is then RetryPolicy.H1Stale's
	// matter. Only a request other than GET looks first, once it was idle for 10 s (OkHttp).
	HangupUnseen
)

// RetryPolicy is which requests that failed before any response byte are sent again on
// another connection, per cause. A refused h2 stream (REFUSED_STREAM, or above the
// server's GOAWAY) is resent, since the server did not process it: RefusedMax times, or as
// MaxAttempts says, and under RefusedReusedOnly not always.
type RetryPolicy struct {
	// MaxAttempts is how many times a request is sent in all, whatever the causes of its
	// resends (Firefox, .NET, curl). 0 has each cause count its own resends, up to its Max.
	MaxAttempts int
	// H1Stale and H2Stale resend after a reused connection of that protocol closed or
	// failed.
	H1Stale Resend
	H2Stale Resend
	// H1New and H2New resend after a connection's first request ended the same way.
	H1New Resend
	H2New Resend
	// H2Reset resends, on any connection, after a RST_STREAM whose code is not
	// REFUSED_STREAM, CANCEL, NO_ERROR or HTTP_1_1_REQUIRED (Firefox).
	H2Reset Resend
	// ConnError resends after the client detected an HTTP/2 connection error, of the causes
	// ConnErrorCauses lists, or of any when it is empty.
	ConnError       Resend
	ConnErrorCauses []ConnErrorCause
	// RefusedMax is how many times a refused request is resent; 0 means 5. It must be 0
	// under MaxAttempts.
	RefusedMax int
	// RefusedReusedOnly resends a refused request only when its connection had carried
	// another (OkHttp 5). It must be false under MaxAttempts.
	RefusedReusedOnly bool
	// RefusedLimit gives up a connection that refused this many streams: it closes once its
	// other streams end, and resends go out on another (1 in curl, 2 in OkHttp). 0 keeps it.
	// Under GoAwayPolicy.ErrorNoNotify it closes with neither GOAWAY nor close_notify when
	// no resend is left (curl).
	RefusedLimit int
}

// Resend is which failed requests a cause sends again, and how many times.
type Resend struct {
	Mode RetryMode
	// Max is how many times the cause resends a request; 0 means 1. It must be 0 under
	// RetryNone and under RetryPolicy.MaxAttempts.
	Max int
	// EOFOnly resends only after the server closed the connection cleanly, and not after a
	// reset or any other failure (.NET). It applies to HTTP/1 alone.
	EOFOnly bool
	// ReusedOnly resends only a request whose connection had carried another (OkHttp). It
	// applies to H2Reset alone, since every other cause tells the two apart.
	ReusedOnly bool
}

// RetryMode is which failed requests are sent again.
type RetryMode int

const (
	RetryNone       RetryMode = iota // none
	RetryUnanswered                  // any
	// RetrySafe is those of a safe method (GET, HEAD, OPTIONS, TRACE, PROPFIND, REPORT and
	// SEARCH) and those whose head the socket never took (Firefox).
	RetrySafe
	RetryNoBody // those without a body, whatever the method
)

// H1Stack is how the client writes HTTP/1 requests.
type H1Stack struct {
	// Version 1.0 never reuses a connection and reads an unframed body to the close.
	Version H1Version
	Headers HeaderTemplate
	// BodyHeaders is the template of a request that has a body or states a length of 0, where
	// the client orders its headers otherwise (Safari); empty: Headers.
	BodyHeaders HeaderTemplate
	// Case is how the client rewrites the caller's header names; template names are
	// already in wire case.
	Case HeaderCase
	// HeadLines writes each line of the head on its own, in a record and a socket write each,
	// and then the body (NZBGet).
	HeadLines bool
	BodyWrite BodyWrite
	// MergeMax has BodyApart send a body of known length in one write with the head all the
	// same, when the two are at most this many octets (Chrome); 0 never does.
	MergeMax int
	// FailNoNotify closes the socket without close_notify when a request fails before its
	// response head (OkHttp).
	FailNoNotify bool
	// LastNotifies sends close_notify when the connection closes after a response that ends it,
	// as one with Connection: close does, whatever the profile's Stack.NoCloseNotify says
	// (Safari).
	LastNotifies bool
	// Connect is the CONNECT request to an HTTP proxy, which clients also spell their own
	// way. The zero template writes Host and then Proxy-Authorization.
	Connect HeaderTemplate
}

// H1Version is the HTTP/1 version the request line names.
type H1Version int

const (
	H1Version11 H1Version = iota
	H1Version10
)

// HeaderCase is how the client rewrites the case of the caller's header names.
type HeaderCase int

const (
	CaseAsGiven HeaderCase = iota
	// CaseTitle is Python's str.title(), as urllib applies it: a letter is uppercase after
	// a non-letter or at the start, and lowercase after a letter, so "x2y" is "X2Y".
	CaseTitle
	// CaseTemplate spells the names the template has as the template does, and leaves the
	// others (Safari).
	CaseTemplate
)

// BodyWrite is how the head and body are grouped into TLS records and socket writes.
type BodyWrite int

const (
	BodyWithHead BodyWrite = iota // head and up to 16 KiB of body in one record
	BodyApart                     // head flushed alone, then the body (urllib, Chrome)
	// BodyRecordApart puts the head and the body's first 16 KiB in records of their own,
	// in one socket write (the OpenSSL client's two SSL_writes).
	BodyRecordApart
)

// HeaderTemplate places the headers the client's library writes itself around the
// caller's, in the library's order and case. Empty, the caller's order is the wire's.
type HeaderTemplate []TemplateField

// TemplateField is one entry of a HeaderTemplate.
type TemplateField struct {
	Name  string // wire case; "" only for the caller slot
	Value string // FieldDefault's value
	Kind  FieldKind
	// Pin, on a computed or default field, writes a caller-sent header of this name at the
	// field's place, as .NET writes Host first. Unpinned, the library adds the header only
	// when the caller sent none, and the caller's stays in the caller's order.
	Pin bool
	// OnCaller, on a computed or default field, is what the library does to the value of a
	// caller-sent header of this name.
	OnCaller CallerValue
	// Hashed has the fields of this entry and its Hashed neighbours, the caller slot's
	// included, leave in the order a CoreFoundation dictionary lists them, which depends on all
	// their names and their number. The template's order is the one they were set in, which
	// decides between names that want the same place (Safari).
	Hashed bool
	// Secure keeps a default field to https and wss, as browsers do Sec-Fetch-Site. Over http and
	// ws the caller's header of this name still goes out, where it would have.
	Secure bool
	// Plain is a default field's value over http and ws, as browsers offer br and zstd over TLS
	// alone; "" is Value.
	Plain string
}

// CallerValue is what a template field does to the value of the caller's header of its
// name.
type CallerValue int

const (
	// CallerKeep sends the caller's value.
	CallerKeep CallerValue = iota
	// CallerOverride sends the field's Value, or the request's computed value, in place of
	// the caller's, as urllib sends Connection: close and OkHttp its own Content-Length.
	// Pinned, it goes out under the template's name at the field's place; unpinned, under
	// the caller's name at the caller's place. With no computed value the caller's stays.
	CallerOverride
	// CallerAppend appends each comma-separated item of the field's Value that the caller's
	// value does not list, as .NET's AutomaticDecompression does to Accept-Encoding. Items
	// compare by their token, case aside; only a FieldDefault has items to append. Looking
	// parses the caller's value, so it goes out as .NET writes the parsed one:
	// "gzip;q=0.5,br" is "gzip; q=0.5, br". A value that is not a list of tokens with
	// optional q-values stays as given and lists nothing.
	CallerAppend
)

// FieldKind is who decides a template field's value.
type FieldKind int

const (
	// FieldCaller with no Name is the slot for the caller's headers, in the caller's
	// order. A named one writes the caller's header of that name at its place, and
	// nothing when the caller sent none.
	FieldCaller FieldKind = iota + 1
	// FieldComputed is Host, Content-Length, Transfer-Encoding or Expect, and for a WebSocket
	// Origin or Sec-WebSocket-Key, written from the request unless the caller sends it; or
	// Traceparent, a new trace's (W3C Trace Context), as .NET writes it for an app that traces.
	FieldComputed
	// FieldDefault writes Value unless the caller sends the header.
	FieldDefault
)

// HeaderField is a header as on the wire: its name in wire case, and its value.
type HeaderField struct {
	Name  string
	Value string
}

// H2Stack is how the client speaks HTTP/2.
type H2Stack struct {
	Settings            []H2Setting // in wire order
	ConnWindowIncrement uint32      // stream-0 WINDOW_UPDATE after SETTINGS; 0: none
	// StreamWindowIncrement is a WINDOW_UPDATE each stream gets right after its HEADERS,
	// raising its receive window above SETTINGS_INITIAL_WINDOW_SIZE (Firefox); 0: none.
	StreamWindowIncrement uint32
	// StreamWindowSize raises each stream's receive window right after its HEADERS went out,
	// with the next frame read or within a millisecond: two WINDOW_UPDATEs that each hold the
	// whole difference between this size and SETTINGS_INITIAL_WINDOW_SIZE, or 65535 before
	// the server acknowledged ours (curl); 0: none.
	StreamWindowSize uint32
	PriorityFrames   []H2PriorityFrame // PRIORITY frames after the preface
	// FirstStreamID is the first request's stream; 0 means 1. OkHttp starts at 3, keeping 1
	// for an h2c upgrade.
	FirstStreamID uint32
	PseudoOrder   [4]PseudoHeader
	Priority      *H2Priority // the HEADERS PRIORITY flag; nil: unset
	// PriorityChain has each stream depend on the newest one still open, rather than on
	// Priority's StreamDep, which it uses when none is (Chrome).
	PriorityChain bool
	Headers       HeaderTemplate // lowercase; e.g. Chrome's "priority: u=0, i"
	BodyHeaders   HeaderTemplate // as H1Stack.BodyHeaders
	// SplitCookies sends the caller's Cookie as a field per pair, split at each "; "
	// (RFC 9113 8.2.3), as browsers do.
	SplitCookies bool
	HPACK        HPACKPolicy
	Start        StartMode
	Writes       H2Writes
	// EndStreamAlone ends a request body with an empty DATA frame that carries END_STREAM
	// (.NET). False sets END_STREAM on the body's last DATA frame.
	EndStreamAlone bool
	// EmptyBodyInHeaders ends a request whose body is known to be empty with its HEADERS
	// (Chrome). False ends it with an empty DATA frame.
	EmptyBodyInHeaders bool
	Flow               FlowPolicy
	Ping               *RTTProbe // nil: sends no PING of its own
	GoAway             GoAwayPolicy
	Refused            RefusalMode // what the hello offers after an origin refused h2
	// NoSettings is what the hello offers after an origin's connection failed with
	// CausePreface. The first connection after that carries no request but its first, as
	// Firefox's did (port 8484).
	NoSettings RefusalMode
	// H1Required is what happens to a request the server reset with HTTP_1_1_REQUIRED.
	H1Required H1Fallback
	// ResetRetires has a connection take no more requests, and close once its last stream
	// ends, after any stream error other than REFUSED_STREAM, and after a request given up
	// while its body waited for the server's 100 (Continue) (OkHttp).
	ResetRetires bool
	// Idle is how an idle h2 connection differs from Conn's; nil keeps Conn's IdleTimeout
	// and TCPKeepAlive, and sends no idle PING.
	Idle *H2Idle
}

// H2Idle is how an idle HTTP/2 connection behaves where the client treats it apart from
// HTTP/1 (Firefox).
type H2Idle struct {
	Timeout      time.Duration // 0 keeps none idle, as ConnPolicy.IdleTimeout
	NoTimeout    bool          // idle ones stay until the server ends them (Chrome); Timeout is 0
	TCPKeepAlive time.Duration // set once h2 is negotiated; 0 sends no probes
	// Ping sends a PING once the connection has read nothing for this long, and again that
	// long after the next frame arrives; 0 sends none. The idle timeout still counts from
	// the last stream.
	Ping time.Duration
	// RequestPing sends a PING right after a request's HEADERS when the connection has read
	// nothing for this long and no PING is unanswered; its payload counts up from 1 (Chrome).
	// 0 sends none.
	RequestPing time.Duration
	// PingTimeout ends the connection when nothing arrives for this long after either PING,
	// streams open or not, as CausePingTimeout; 0 waits forever.
	PingTimeout time.Duration
	// H1Required is what a connection does once a stream of its was reset with
	// HTTP_1_1_REQUIRED; nil: what others do.
	H1Required *H1RequiredPing
}

// H1RequiredPing has the connection stay open past its idle timeout and send a PING at every
// interval it carries no stream, whose payload counts up from 0 in little-endian (Safari).
type H1RequiredPing struct {
	Unused time.Duration // the interval while no stream got a response
	Used   time.Duration // the interval once one did
	// MaxUnanswered ends the PINGs, not the connection, after this many without an answer; 0
	// never does.
	MaxUnanswered int
}

type (
	// H2Setting is one SETTINGS entry; IDs other than the named ones go out as given.
	H2Setting struct {
		ID    H2SettingID
		Value uint32
	}
	// H2SettingID is a SETTINGS identifier as on the wire (RFC 9113 6.5.2).
	H2SettingID uint16
	// H2Priority is RFC 7540 priority data; Weight is the wire value (weight minus one).
	// A non-nil all-zero value still sets the flag.
	H2Priority struct {
		StreamDep uint32
		Exclusive bool
		Weight    uint8
	}
	// H2PriorityFrame is a PRIORITY frame the client sends after its preface, as old
	// Firefox did to build its dependency tree.
	H2PriorityFrame struct {
		StreamID uint32
		Priority H2Priority
	}
	// H2Writes is how frames group into TLS records and socket writes. By default each
	// input's frames leave as one record in one write: the preface with SETTINGS and
	// WINDOW_UPDATE, each request's HEADERS, each run of request body DATA.
	H2Writes struct {
		// RequestWithPreface holds the preface's write for the first request's HEADERS.
		RequestWithPreface bool
		// HeadersWithBody holds the HEADERS of a request with a body for its first DATA
		// frames, and with EndStreamAlone the empty END_STREAM frame, in one record. Any
		// other write on the connection takes them along sooner (.NET, OkHttp).
		HeadersWithBody bool
		// BodyFirst starts a request with a body only once the body yields its first octets
		// or ends, since one thread reads it and writes the socket (curl).
		BodyFirst bool
		// Data is how much of a body waits before it goes out.
		Data DataWrite
		// ControlRecords ends a record after the preface and after each frame other than
		// HEADERS, CONTINUATION and DATA, so a write carries a record per control frame
		// and per run of request frames (OkHttp's writer flushes each).
		ControlRecords bool
	}
)

// DataWrite is when the DATA of a body that arrives in pieces goes out.
type DataWrite int

const (
	DataAtOnce DataWrite = iota // as the body yields it
	// DataBuffered holds DATA frames, and HEADERS held before them, until 32 KiB wait, the
	// body ends, a send window runs out or the connection writes anything else (.NET).
	DataBuffered
	// DataFilled fills each frame but the last to 16 KiB before it goes (OkHttp).
	DataFilled
)

const (
	SettingHeaderTableSize       H2SettingID = 0x1
	SettingEnablePush            H2SettingID = 0x2
	SettingMaxConcurrentStreams  H2SettingID = 0x3
	SettingInitialWindowSize     H2SettingID = 0x4
	SettingMaxFrameSize          H2SettingID = 0x5
	SettingMaxHeaderListSize     H2SettingID = 0x6
	SettingEnableConnectProtocol H2SettingID = 0x8 // RFC 8441
	SettingNoRFC7540Priorities   H2SettingID = 0x9 // RFC 9218
)

// PseudoHeader is a request pseudo-header; PseudoOrder is the order HEADERS carries them.
type PseudoHeader int

const (
	PseudoMethod PseudoHeader = iota + 1
	PseudoAuthority
	PseudoScheme
	PseudoPath
)

// StartMode is when the client sends its first request on a new connection.
type StartMode int

const (
	StartImmediately   StartMode = iota // right after the preface
	StartAfterSettings                  // once the server's SETTINGS arrive
	// StartSoon is once the server's SETTINGS arrive or a millisecond passed, whichever is
	// first (Chrome, whose first request took 0.7 ms to follow the preface).
	StartSoon
)

// HPACKPolicy is how the client's encoder represents fields.
type HPACKPolicy struct {
	Huffman Huffman
	// IndexStatic is the static-table entries (RFC 7541 A) whose full matches go out
	// indexed; any other full match is a literal. 0: none.
	IndexStatic  StaticSet
	Insert       Insert
	Never        []string // lowercase names always sent never-indexed
	NoIndex      []string // lowercase names, pseudo-headers included, Insert leaves out
	MaxTableSize uint32   // the encoder's own cap; 0 means 4096
	// IgnoreMaxTableSize drops a SETTINGS_HEADER_TABLE_SIZE of 2^32-1, which OkHttp reads as
	// one the server never sent.
	IgnoreMaxTableSize bool
	// AnnounceUnchanged announces the table size after every SETTINGS_HEADER_TABLE_SIZE,
	// even one that leaves it as it was (nghttp2).
	AnnounceUnchanged bool
	Literal           LiteralName
	// NeverShortCookies sends a cookie value under 20 bytes never-indexed (nghttp2, Firefox).
	NeverShortCookies bool
	// MaxEntryPercent keeps a field whose entry (RFC 7541 4.1) is above this share of the
	// table's size out of it, sent as a literal without indexing (75 in nghttp2, 50 in
	// Firefox). 0 has no limit: a field larger than the table empties it.
	MaxEntryPercent uint8
}

// LiteralName is which table entry names a literal whose name a table holds.
type LiteralName int

const (
	// NameMatching names the static entry equal to the field when there is one, else the
	// first static entry with its name, else the newest dynamic one (x/net).
	NameMatching LiteralName = iota
	// NameFirst names the first static entry with the name, else the newest dynamic one,
	// as .NET names every path but "/" by :path "/" (4).
	NameFirst
	// NameLast names the last entry with the name, the oldest dynamic one or else the last
	// static one, as Firefox's encoder does (":path" is 5).
	NameLast
)

// StaticSet is a set of HPACK static-table indexes, 1 to 61: bit i holds index i.
type StaticSet uint64

// StaticIndexes returns the set of the given indexes. An index outside 1..61 makes a set
// that Validate rejects.
func StaticIndexes(indexes ...int) StaticSet {
	var s StaticSet
	for _, i := range indexes {
		s |= staticBit(i)
	}
	return s
}

// StaticSpan returns the set of the indexes first through last.
func StaticSpan(first, last int) StaticSet {
	var s StaticSet
	for i := first; i <= last; i++ {
		s |= staticBit(i)
	}
	return s
}

// Has reports whether s holds index i.
func (s StaticSet) Has(i int) bool {
	return 1 <= i && i <= _staticTableLen && s&(1<<i) != 0
}

// staticBit is index i's bit; bit 0, which no index has, for one outside 1..61.
func staticBit(i int) StaticSet {
	if i < 1 || i > _staticTableLen {
		return 1
	}
	return 1 << i
}

type (
	// Huffman is when string literals are Huffman-coded.
	Huffman int
	// Insert is which literals enter the dynamic table; full dynamic matches go out
	// indexed.
	Insert int
)

const (
	HuffmanNever   Huffman = iota + 1 // .NET
	HuffmanShorter                    // when the coded string is shorter
	HuffmanAlways                     // even when the coded string is no shorter (Firefox)
)

const (
	InsertNone    Insert = iota + 1 // never, so it never announces a table size (.NET)
	InsertRegular                   // regular fields and :authority (Chromium, OkHttp)
	InsertAll
)

// FlowPolicy is when the client returns flow-control window to the server.
type FlowPolicy struct {
	// UpdateDivisor sends a WINDOW_UPDATE once 1/UpdateDivisor of a window is consumed;
	// 0 means 2. A stream whose END_STREAM arrived gets none.
	UpdateDivisor uint32
	// StreamUpdate sends a stream's WINDOW_UPDATE once this many octets of its window are
	// consumed, in place of UpdateDivisor's share (Safari); 0: UpdateDivisor.
	StreamUpdate uint32
	// Growth doubles a stream's window, up to Max, while the window and not the round
	// trip limits it (.NET). nil keeps windows fixed. It needs Ping for the RTT.
	Growth *WindowGrowth
	// SmallAfter returns whatever was consumed, however little, once a window's last
	// WINDOW_UPDATE is this old (Chrome); 0 always waits for UpdateDivisor's share.
	SmallAfter time.Duration
}

// WindowGrowth caps how far FlowPolicy.Growth may grow a stream's window.
type WindowGrowth struct{ Max uint32 }

// RTTProbe pings when HEADERS or DATA arrive and none is in flight: Burst at once, then
// at most one per Interval (.NET). Burst 0 pings once per Interval from the start.
type RTTProbe struct {
	Burst    int
	Interval time.Duration
	Payload  PingPayload
	// CarryWindowUpdate returns the connection window consumed so far right before each
	// probe (.NET 8 and later).
	CarryWindowUpdate bool
}

// PingPayload is the 8 bytes an RTTProbe's PINGs carry.
type PingPayload int

const (
	PayloadCountDown PingPayload = iota + 1 // -1, -2, ... big-endian (.NET)
	PayloadZero
)

// GoAwayPolicy is how the client ends connections, its own and the server's.
type GoAwayPolicy struct {
	Drain   DrainMode
	OnError ErrorAction
	OnClose CloseAction
	// OnHangup writes GOAWAY(NO_ERROR) when the server closes the connection, in place of only
	// closing it too. As with CloseGoAway, a GOAWAY of the server's own stops it, except under
	// CloseGoAwayAlways (Firefox, OkHttp).
	OnHangup bool
	// CloseDebug is the debug data of OnClose's GOAWAY.
	CloseDebug string
	// ErrorNoNotify closes the socket after a connection error without close_notify (curl).
	ErrorNoNotify bool
	// ErrorLinger leaves the socket open for this long after a connection error (curl: 1 s), or
	// until the server closes it, or sends more, which goes unread and so resets the connection.
	// The requests on it fail only then, or once they send body. The socket closes and they
	// fail at once when the frame at fault is on an open stream (CauseSettingsStreamID,
	// CausePingStreamID, CauseStreamWindowIncrement, CauseStreamWindow and CausePush), or when
	// a response head, the end of a response or an RST_STREAM came before it in the same TLS
	// record.
	ErrorLinger time.Duration
	// TooLargeResets closes after a frame above SETTINGS_MAX_FRAME_SIZE with the rest of it
	// unread, which resets the connection (Chrome). Else the client reads the frame first.
	TooLargeResets bool
	// Rules is what the client does over the causes it lists. Any other cause ends the
	// connection as OnError says, with the broken rule's code and no debug data.
	Rules []ErrorRule
}

// ErrorRule is what the client does when the server breaks one of HTTP/2's rules.
type ErrorRule struct {
	Cause  ConnErrorCause
	Action RuleAction
	Code   H2ErrorCode // the GOAWAY's, or a stream error's RST_STREAM's; 0 keeps the rule's
	// Debug is the GOAWAY's debug data, as Chrome and curl write a text of their own per
	// error. In it {delta} stands for the octets a flow-control error adds to a window or
	// takes from it, and {window} for the window before them.
	Debug string
}

// RuleAction is how the client answers a broken rule.
type RuleAction int

const (
	RuleDefault RuleAction = iota // a connection error, or the stream error the cause names
	// RuleIgnore drops the frame or the SETTINGS value, or lets the window grow, and goes on.
	// Only the causes that say so may be ignored.
	RuleIgnore
	// RuleFatal makes a stream error, CauseStreamWindow's or CauseStreamWindowIncrement's, a
	// connection error.
	RuleFatal
	// RuleCancel ends the connection as if nothing were wrong: an RST_STREAM(NO_ERROR) for each
	// open stream and a GOAWAY(NO_ERROR), in one write. It makes a stream error a connection
	// error (Safari).
	RuleCancel
)

// ConnErrorCause is a rule of HTTP/2 the server can break. Each names the error code the RFC
// gives it, and all but CauseStreamWindow and CauseStreamWindowIncrement are connection errors (RFC 9113
// 5.4.1). "May be
// ignored" allows RuleIgnore.
type ConnErrorCause int

const (
	// CauseFrameSize is a control frame other than PING whose length its type forbids, as a
	// 5-octet SETTINGS (FRAME_SIZE_ERROR).
	CauseFrameSize ConnErrorCause = iota + 1
	// CausePingSize is a PING that is not 8 octets (FRAME_SIZE_ERROR).
	CausePingSize
	// CauseDataTooLarge is a DATA frame above the client's SETTINGS_MAX_FRAME_SIZE
	// (FRAME_SIZE_ERROR).
	CauseDataTooLarge
	// CauseFrameTooLarge is any other frame above it (FRAME_SIZE_ERROR).
	CauseFrameTooLarge
	// CauseDataStreamID and CauseHeadersStreamID are DATA and HEADERS on stream 0
	// (PROTOCOL_ERROR). CauseHeadersStreamID may be ignored; its block is still decoded.
	CauseDataStreamID
	CauseHeadersStreamID
	// CauseSettingsStreamID and CausePingStreamID are SETTINGS and PING on a stream
	// (PROTOCOL_ERROR).
	CauseSettingsStreamID
	CausePingStreamID
	// CauseWindowIncrement is a WINDOW_UPDATE of 0 for the connection (PROTOCOL_ERROR).
	CauseWindowIncrement
	// CauseStreamWindowIncrement is a WINDOW_UPDATE of 0 for a stream (PROTOCOL_ERROR), a
	// stream error unless RuleFatal makes it a connection error.
	CauseStreamWindowIncrement
	// CausePadding is DATA with more padding than payload (PROTOCOL_ERROR).
	CausePadding
	// CauseMalformedFrame is any other frame the client cannot parse (PROTOCOL_ERROR).
	CauseMalformedFrame
	// CauseHeaderBlock is a header block another frame interrupts (PROTOCOL_ERROR).
	CauseHeaderBlock
	// CauseContinuation is a CONTINUATION outside a header block (PROTOCOL_ERROR). It may be
	// ignored, its fragment never decoded.
	CauseContinuation
	// CauseHPACKIndex is a header block that names an entry past both tables
	// (COMPRESSION_ERROR).
	CauseHPACKIndex
	// CauseHPACKTableSize is one whose table size update is above the client's
	// SETTINGS_HEADER_TABLE_SIZE (COMPRESSION_ERROR).
	CauseHPACKTableSize
	// CauseHPACKTruncated is one that ends inside a field (COMPRESSION_ERROR).
	CauseHPACKTruncated
	// CauseCompression is any other one the HPACK decoder rejects (COMPRESSION_ERROR).
	CauseCompression
	// CausePreface is a server whose first frame is not SETTINGS (PROTOCOL_ERROR). It may be
	// ignored.
	CausePreface
	// CausePushEnabled is SETTINGS_ENABLE_PUSH 1, which only a client may send, and
	// CausePushSetting one above 1 (PROTOCOL_ERROR). Both may be ignored.
	CausePushEnabled
	CausePushSetting
	// CauseWindowSetting is SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1 (FLOW_CONTROL_ERROR).
	// It may be ignored.
	CauseWindowSetting
	// CauseFrameSizeSetting is SETTINGS_MAX_FRAME_SIZE outside 2^14..2^24-1
	// (PROTOCOL_ERROR). It may be ignored.
	CauseFrameSizeSetting
	// CauseConnWindow is a WINDOW_UPDATE that grows the connection's window past 2^31-1
	// (FLOW_CONTROL_ERROR). It may be ignored.
	CauseConnWindow
	// CauseStreamWindow is a stream's window grown past 2^31-1 (FLOW_CONTROL_ERROR): a stream
	// error over a WINDOW_UPDATE unless RuleFatal, and a connection error over SETTINGS. It
	// may be ignored.
	CauseStreamWindow
	// CauseConnData is DATA beyond the connection's window (FLOW_CONTROL_ERROR). It may be
	// ignored.
	CauseConnData
	// CausePush is a PUSH_PROMISE after the client's SETTINGS_ENABLE_PUSH=0
	// (PROTOCOL_ERROR).
	CausePush
	// CausePingTimeout is no frame for H2Idle.PingTimeout after a PING of ours
	// (INTERNAL_ERROR). Its requests fail as those of a lost connection do.
	CausePingTimeout
)

// _ignorable is the causes a client can let pass and keep its state in step with the
// server's.
var _ignorable = map[ConnErrorCause]bool{
	CauseHeadersStreamID:  true,
	CauseContinuation:     true,
	CausePreface:          true,
	CausePushEnabled:      true,
	CausePushSetting:      true,
	CauseWindowSetting:    true,
	CauseFrameSizeSetting: true,
	CauseConnWindow:       true,
	CauseStreamWindow:     true,
	CauseConnData:         true,
}

// H2ErrorCode is an HTTP/2 error code as on the wire (RFC 9113 7).
type H2ErrorCode uint32

const (
	H2NoError            H2ErrorCode = 0x0
	H2ProtocolError      H2ErrorCode = 0x1
	H2InternalError      H2ErrorCode = 0x2
	H2FlowControlError   H2ErrorCode = 0x3
	H2SettingsTimeout    H2ErrorCode = 0x4
	H2StreamClosed       H2ErrorCode = 0x5
	H2FrameSizeError     H2ErrorCode = 0x6
	H2RefusedStream      H2ErrorCode = 0x7
	H2Cancel             H2ErrorCode = 0x8
	H2CompressionError   H2ErrorCode = 0x9
	H2ConnectError       H2ErrorCode = 0xa
	H2EnhanceYourCalm    H2ErrorCode = 0xb
	H2InadequateSecurity H2ErrorCode = 0xc
	H2HTTP11Required     H2ErrorCode = 0xd
)

var _h2ErrorCodeNames = [...]string{
	H2NoError:            "NO_ERROR",
	H2ProtocolError:      "PROTOCOL_ERROR",
	H2InternalError:      "INTERNAL_ERROR",
	H2FlowControlError:   "FLOW_CONTROL_ERROR",
	H2SettingsTimeout:    "SETTINGS_TIMEOUT",
	H2StreamClosed:       "STREAM_CLOSED",
	H2FrameSizeError:     "FRAME_SIZE_ERROR",
	H2RefusedStream:      "REFUSED_STREAM",
	H2Cancel:             "CANCEL",
	H2CompressionError:   "COMPRESSION_ERROR",
	H2ConnectError:       "CONNECT_ERROR",
	H2EnhanceYourCalm:    "ENHANCE_YOUR_CALM",
	H2InadequateSecurity: "INADEQUATE_SECURITY",
	H2HTTP11Required:     "HTTP_1_1_REQUIRED",
}

// String returns the code's RFC 9113 name, or its hex value when it has none.
func (c H2ErrorCode) String() string {
	if int(c) < len(_h2ErrorCodeNames) {
		return _h2ErrorCodeNames[c]
	}
	return "unknown error code 0x" + strconv.FormatUint(uint64(c), 16)
}

type (
	// DrainMode is what the client does with a connection after the server's GOAWAY.
	DrainMode int
	// ErrorAction is what the client sends when it detects a connection error.
	ErrorAction int
	// CloseAction is what the client sends when it closes an idle connection.
	CloseAction int
	// RefusalMode is what the hello offers to an origin that HTTP/2 failed with once.
	RefusalMode int
)

const (
	DrainUntilIdle DrainMode = iota // the idle timeout ends the connection
	DrainClose                      // close when the last stream ends (.NET)
	// DrainUntilNextRequest leaves the connection open until the next request to its origin
	// finds it drained with no stream left, and closes it before dialing (OkHttp's pool).
	DrainUntilNextRequest
)

const (
	ErrorClose           ErrorAction = iota // close the socket
	ErrorGoAwayAndResets                    // GOAWAY, then RST_STREAM per open stream (OkHttp)
	ErrorGoAway                             // GOAWAY with the error's code (Chrome, Firefox)
)

const (
	CloseQuiet CloseAction = iota // close the socket
	// CloseGoAway writes GOAWAY(NO_ERROR) before closing, unless the server's GOAWAY
	// arrived (OkHttp).
	CloseGoAway
	// CloseGoAwayAlways writes GOAWAY(NO_ERROR) before closing, after the server's GOAWAY
	// too (Firefox).
	CloseGoAwayAlways
)

// H1Fallback is what the client does with a request the server reset with HTTP_1_1_REQUIRED.
// A resend goes out over HTTP/1.1, at once and outside RetryPolicy's budgets, on a connection
// whose hello offers http/1.1 alone.
type H1Fallback int

const (
	H1FallbackNone H1Fallback = iota // the request fails (.NET, OkHttp)
	// H1FallbackRequest resends that request; the next one tries the h2 connection again.
	H1FallbackRequest
	// H1FallbackReused is H1FallbackRequest, and closes an h2 connection the request was not
	// the first on (curl).
	H1FallbackReused
	// H1FallbackOrigin resends it, closes the h2 connection once its streams end, and
	// speaks HTTP/1.1 to the origin from then on (Chrome).
	H1FallbackOrigin
)

const (
	RefusalKeepOffering RefusalMode = iota // the same hello every time
	RefusalNoALPN                          // no ALPN at all, WithALPN() (.NET)
	RefusalH1Only                          // WithALPN("http/1.1")
)

const (
	_maxWindow      = 1<<31 - 1 // RFC 9113 6.9.1
	_maxStreamID    = 1<<31 - 1
	_initialWindow  = 65535
	_minFrameSize   = 1 << 14
	_maxFrameSize   = 1<<24 - 1
	_staticTableLen = 61 // RFC 7541 A
	_staticIndexes  = StaticSet(1<<(_staticTableLen+1) - 2)
	// _maxGoAwayDebug fits a GOAWAY in the smallest SETTINGS_MAX_FRAME_SIZE.
	_maxGoAwayDebug = _minFrameSize - 8
	_tokenSymbols   = "!#$%&'*+-.^_`|~"
)

var (
	_computedFields = []string{
		"host", "content-length", "transfer-encoding", "expect", "origin",
		"sec-websocket-key", "traceparent",
	}
	// _connectionFields are the connection-specific fields RFC 9113 8.2.2 bans from h2.
	_connectionFields = []string{
		"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade",
	}
)

// Validate reports a stack that HTTP clients cannot run: an out-of-range enum, a malformed
// header template, an HTTP/2 value the RFCs forbid, or knobs that contradict each other.
func (s HTTPStack) Validate() error {
	if err := s.validate(); err != nil {
		return fmt.Errorf("wiredin: http: %w", err)
	}
	return nil
}

func (s HTTPStack) validate() error {
	if s.Spelling < SpellingKept || s.Spelling > SpellingDotNet6 {
		return fmt.Errorf("unknown header spelling %d", s.Spelling)
	}
	if err := s.H1.validate(); err != nil {
		return fmt.Errorf("h1: %w", err)
	}
	if err := s.Conn.validate(); err != nil {
		return fmt.Errorf("conn: %w", err)
	}
	if err := s.Expect.validate(); err != nil {
		return fmt.Errorf("expect: %w", err)
	}
	if err := s.WebSocket.validate(); err != nil {
		return fmt.Errorf("websocket: %w", err)
	}
	if s.H2 == nil {
		return nil
	}
	if err := s.H2.validate(); err != nil {
		return fmt.Errorf("h2: %w", err)
	}
	return nil
}

func (e *ExpectPolicy) validate() error {
	switch {
	case e == nil:
		return nil
	case e.Timeout < 0:
		return fmt.Errorf("negative timeout %v", e.Timeout)
	case e.Above < 0:
		return fmt.Errorf("negative body length %d", e.Above)
	case e.Retry417 && e.Above == 0:
		return errors.New("a resend after 417 of a header the client never adds")
	}
	return nil
}

func (c ConnPolicy) validate() error {
	switch {
	case c.IdleTimeout < 0:
		return fmt.Errorf("negative idle timeout %v", c.IdleTimeout)
	case c.IdleCheck < IdleOnTimer || c.IdleCheck > IdleOnRequest:
		return fmt.Errorf("unknown idle check %d", c.IdleCheck)
	case c.IdleCheck != IdleOnTimer && c.IdleTimeout == 0:
		return errors.New("idle check without an idle timeout, which keeps none idle")
	case c.IdleCheckEvery < 0:
		return fmt.Errorf("negative idle check interval %v", c.IdleCheckEvery)
	case c.IdleCheckEvery > 0 && c.IdleCheck != IdleOnRequest:
		return errors.New("an idle check interval without IdleOnRequest")
	case c.Hangup < HangupOnRequest || c.Hangup > HangupUnseen:
		return fmt.Errorf("unknown hangup mode %d", c.Hangup)
	case c.Hangup == HangupReset && c.IdleCheck != IdleOnSocketRequest:
		return errors.New("HangupReset without IdleOnSocketRequest, whose checks reset")
	case c.ForgetAfter < 0:
		return fmt.Errorf("negative refusal memory %v", c.ForgetAfter)
	case c.MaxAge < 0:
		return fmt.Errorf("negative max age %v", c.MaxAge)
	case c.MaxAge > 0 && c.IdleCheck == IdleOnTimer:
		return errors.New("a max age under IdleOnTimer, which checks no connection's age")
	case c.TCPKeepAlive < 0:
		return fmt.Errorf("negative TCP keep-alive %v", c.TCPKeepAlive)
	case c.ProbeInterval < 0:
		return fmt.Errorf("negative TCP keep-alive probe interval %v", c.ProbeInterval)
	case c.TCPUserTimeout < 0:
		return fmt.Errorf("negative TCP user timeout %v", c.TCPUserTimeout)
	case c.ProbeInterval > 0 && c.TCPKeepAlive == 0:
		return errors.New("a TCP keep-alive probe interval without a TCP keep-alive")
	case c.LongKeepAlive != nil && (c.LongKeepAlive.After <= 0 || c.LongKeepAlive.Idle <= 0):
		return fmt.Errorf("long TCP keep-alive %+v is not positive", *c.LongKeepAlive)
	}
	if err := c.Retry.validate(); err != nil {
		return fmt.Errorf("retry %w", err)
	}
	return nil
}

func (p RetryPolicy) validate() error {
	if p.MaxAttempts < 0 {
		return fmt.Errorf("max attempts: negative %d", p.MaxAttempts)
	}
	for _, r := range []struct {
		what string
		r    Resend
		h1   bool
	}{
		{what: "h1 stale", r: p.H1Stale, h1: true},
		{what: "h2 stale", r: p.H2Stale},
		{what: "h1 new", r: p.H1New, h1: true},
		{what: "h2 new", r: p.H2New},
		{what: "h2 reset", r: p.H2Reset},
		{what: "conn error", r: p.ConnError},
	} {
		err := r.r.validate()
		switch {
		case err != nil:
		case p.MaxAttempts > 0 && r.r.Max != 0:
			err = fmt.Errorf("max %d under max attempts %d", r.r.Max, p.MaxAttempts)
		case r.r.EOFOnly && !r.h1:
			err = errors.New("EOF only applies to HTTP/1")
		case r.r.ReusedOnly && r.what != "h2 reset":
			err = errors.New("reused only applies to h2 reset")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", r.what, err)
		}
	}
	if len(p.ConnErrorCauses) > 0 && p.ConnError.Mode == RetryNone {
		return errors.New("conn error: causes with no mode")
	}
	switch {
	case p.RefusedMax < 0:
		return fmt.Errorf("negative refused max %d", p.RefusedMax)
	case p.MaxAttempts > 0 && p.RefusedMax != 0:
		return fmt.Errorf("refused max %d under max attempts %d", p.RefusedMax, p.MaxAttempts)
	case p.MaxAttempts > 0 && p.RefusedReusedOnly:
		return fmt.Errorf("refused reused only under max attempts %d", p.MaxAttempts)
	case p.RefusedLimit < 0:
		return fmt.Errorf("negative refused limit %d", p.RefusedLimit)
	}
	seen := make(map[ConnErrorCause]bool, len(p.ConnErrorCauses))
	for _, c := range p.ConnErrorCauses {
		switch {
		case c < CauseFrameSize || c > CausePush:
			return fmt.Errorf("conn error: unknown cause %d", c)
		case seen[c]:
			return fmt.Errorf("conn error: cause %d appears twice", c)
		}
		seen[c] = true
	}
	return nil
}

func (r Resend) validate() error {
	switch {
	case r.Mode < RetryNone || r.Mode > RetryNoBody:
		return fmt.Errorf("unknown mode %d", r.Mode)
	case r.Max < 0:
		return fmt.Errorf("negative max %d", r.Max)
	case r.Mode == RetryNone && r.Max != 0:
		return fmt.Errorf("max %d with no mode", r.Max)
	case r.Mode == RetryNone && r.EOFOnly:
		return errors.New("EOF only with no mode")
	case r.Mode == RetryNone && r.ReusedOnly:
		return errors.New("reused only with no mode")
	}
	return nil
}

func (h H1Stack) validate() error {
	switch {
	case h.Version < H1Version11 || h.Version > H1Version10:
		return fmt.Errorf("unknown version %d", h.Version)
	case h.Case < CaseAsGiven || h.Case > CaseTemplate:
		return fmt.Errorf("unknown header case %d", h.Case)
	case h.BodyWrite < BodyWithHead || h.BodyWrite > BodyRecordApart:
		return fmt.Errorf("unknown body write %d", h.BodyWrite)
	case h.HeadLines && h.BodyWrite != BodyWithHead:
		return errors.New("a head in lines has no body write")
	case h.MergeMax < 0:
		return fmt.Errorf("negative merged body limit %d", h.MergeMax)
	case h.MergeMax > 0 && h.BodyWrite != BodyApart:
		return errors.New("a merged body limit without BodyApart")
	}
	if err := h.Headers.validate(false); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	if err := h.BodyHeaders.validate(false); err != nil {
		return fmt.Errorf("body headers: %w", err)
	}
	if h.Version == H1Version10 && (slices.ContainsFunc(h.Headers, isTransferEncoding) ||
		slices.ContainsFunc(h.BodyHeaders, isTransferEncoding)) {
		return errors.New("headers: HTTP/1.0 has no Transfer-Encoding")
	}
	if err := h.Connect.validate(false); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	return nil
}

func (t HeaderTemplate) validate(h2 bool) error {
	slot := false
	seen := make(map[string]bool, len(t))
	for _, f := range t {
		switch {
		case f.Kind < FieldCaller || f.Kind > FieldDefault:
			return fmt.Errorf("field %q has unknown kind %d", f.Name, f.Kind)
		case f.OnCaller < CallerKeep || f.OnCaller > CallerAppend:
			return fmt.Errorf("field %q has unknown caller value %d", f.Name, f.OnCaller)
		case f.Kind != FieldDefault && f.Value != "":
			return fmt.Errorf("field %q has a value but is not FieldDefault", f.Name)
		case f.Kind != FieldDefault && (f.Secure || f.Plain != ""):
			return fmt.Errorf("field %q goes by the scheme but is not FieldDefault", f.Name)
		case f.Secure && f.Plain != "":
			return fmt.Errorf("field %q has a value over http, where it is left out", f.Name)
		case f.Kind == FieldCaller && f.Pin:
			return fmt.Errorf("caller field %q is pinned; it always places", f.Name)
		case f.Kind == FieldCaller && f.OnCaller != CallerKeep:
			return fmt.Errorf("caller field %q changes the caller's value", f.Name)
		case f.OnCaller == CallerAppend && f.Kind != FieldDefault:
			return fmt.Errorf("field %q appends but is not FieldDefault", f.Name)
		}
		if f.Name == "" {
			if f.Kind != FieldCaller {
				return fmt.Errorf("a field of kind %d has no name", f.Kind)
			}
			if slot {
				return errors.New("more than one caller slot")
			}
			slot = true
			continue
		}
		if err := validField(f.Name, f.Value); err != nil {
			return err
		}
		if err := validField(f.Name, f.Plain); err != nil {
			return err
		}
		key := strings.ToLower(f.Name)
		switch {
		case seen[key]:
			return fmt.Errorf("field %q appears twice", f.Name)
		case f.Kind == FieldComputed && !slices.Contains(_computedFields, key):
			return fmt.Errorf("field %q cannot be computed", f.Name)
		case h2 && key != f.Name:
			return fmt.Errorf("field %q is not lowercase", f.Name)
		case h2 && slices.Contains(_connectionFields, key):
			return fmt.Errorf("field %q is connection-specific", f.Name)
		}
		seen[key] = true
	}
	return nil
}

func isTransferEncoding(f TemplateField) bool {
	return strings.EqualFold(f.Name, "transfer-encoding")
}

func validField(name, value string) error {
	if !isToken(name) {
		return fmt.Errorf("field name %q is not a token", name)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("field %q has CR, LF or NUL in its value", name)
	}
	return nil
}

// isToken reports whether s is an RFC 9110 5.6.2 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		isAlnum := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if !isAlnum && !strings.ContainsRune(_tokenSymbols, rune(c)) {
			return false
		}
	}
	return true
}

func (h *H2Stack) validate() error {
	seen := make(map[H2SettingID]bool, len(h.Settings))
	for _, s := range h.Settings {
		if seen[s.ID] {
			return fmt.Errorf("setting %#x appears twice", s.ID)
		}
		seen[s.ID] = true
		if err := s.validate(); err != nil {
			return err
		}
	}
	if h.ConnWindowIncrement > _maxWindow-_initialWindow {
		return fmt.Errorf("conn window increment %d grows the window past 2^31-1",
			h.ConnWindowIncrement)
	}
	if int64(h.StreamWindowIncrement) > _maxWindow-h.initialWindow() {
		return fmt.Errorf("stream window increment %d grows a stream's window past 2^31-1",
			h.StreamWindowIncrement)
	}
	if err := h.validateWindowSize(); err != nil {
		return err
	}
	for _, p := range h.PriorityFrames {
		if err := p.validate(); err != nil {
			return err
		}
	}
	if h.FirstStreamID%2 == 0 && h.FirstStreamID != 0 || h.FirstStreamID > _maxStreamID {
		return fmt.Errorf("first stream id %d is not odd and below 2^31", h.FirstStreamID)
	}
	if err := validPseudoOrder(h.PseudoOrder); err != nil {
		return err
	}
	if h.Priority != nil && h.Priority.StreamDep > _maxStreamID {
		return fmt.Errorf("priority depends on stream %d", h.Priority.StreamDep)
	}
	if h.PriorityChain && h.Priority == nil {
		return errors.New("a priority chain without Priority")
	}
	if err := h.Headers.validate(true); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	if err := h.BodyHeaders.validate(true); err != nil {
		return fmt.Errorf("body headers: %w", err)
	}
	if err := h.HPACK.validate(); err != nil {
		return fmt.Errorf("hpack: %w", err)
	}
	switch {
	case h.Start < StartImmediately || h.Start > StartSoon:
		return fmt.Errorf("unknown start mode %d", h.Start)
	case h.Writes.BodyFirst && !h.Writes.HeadersWithBody:
		return errors.New("a request that waits for its body without HeadersWithBody")
	case h.GoAway.ErrorLinger < 0:
		return fmt.Errorf("negative error linger %v", h.GoAway.ErrorLinger)
	case h.GoAway.ErrorLinger > 0 && h.GoAway.OnError == ErrorClose:
		return errors.New("a socket left open after an error under ErrorClose")
	case h.Writes.RequestWithPreface && h.Start != StartImmediately:
		return errors.New("a request cannot share the preface's write and wait for SETTINGS")
	case h.Writes.Data < DataAtOnce || h.Writes.Data > DataFilled:
		return fmt.Errorf("unknown data write %d", h.Writes.Data)
	case h.Flow.SmallAfter < 0:
		return fmt.Errorf("negative small window update delay %v", h.Flow.SmallAfter)
	case int64(h.Flow.StreamUpdate) > h.initialWindow():
		return fmt.Errorf("a stream window update after %d octets, which its window never holds",
			h.Flow.StreamUpdate)
	case h.Flow.Growth != nil && h.Ping == nil:
		return errors.New("window growth needs Ping to measure the round trip")
	case h.Flow.Growth != nil && (h.Flow.Growth.Max == 0 || h.Flow.Growth.Max > _maxWindow):
		return fmt.Errorf("window growth max %d is not in 1..2^31-1", h.Flow.Growth.Max)
	case h.GoAway.Drain < DrainUntilIdle || h.GoAway.Drain > DrainUntilNextRequest:
		return fmt.Errorf("unknown drain mode %d", h.GoAway.Drain)
	case h.GoAway.OnError < ErrorClose || h.GoAway.OnError > ErrorGoAway:
		return fmt.Errorf("unknown error action %d", h.GoAway.OnError)
	case h.GoAway.OnClose < CloseQuiet || h.GoAway.OnClose > CloseGoAwayAlways:
		return fmt.Errorf("unknown close action %d", h.GoAway.OnClose)
	case h.Refused < RefusalKeepOffering || h.Refused > RefusalH1Only:
		return fmt.Errorf("unknown refusal mode %d", h.Refused)
	case h.NoSettings < RefusalKeepOffering || h.NoSettings > RefusalH1Only:
		return fmt.Errorf("unknown refusal mode %d after no SETTINGS", h.NoSettings)
	case h.H1Required < H1FallbackNone || h.H1Required > H1FallbackOrigin:
		return fmt.Errorf("unknown HTTP/1.1 fallback %d", h.H1Required)
	}
	if err := h.GoAway.validateDebug(); err != nil {
		return err
	}
	if err := h.Idle.validate(); err != nil {
		return err
	}
	if h.Ping == nil {
		return nil
	}
	return h.Ping.validate()
}

func (i *H2Idle) validate() error {
	if i == nil {
		return nil
	}
	for _, d := range []struct {
		what string
		d    time.Duration
	}{
		{"idle timeout", i.Timeout},
		{"idle TCP keep-alive", i.TCPKeepAlive},
		{"idle ping", i.Ping},
		{"request ping", i.RequestPing},
		{"idle ping timeout", i.PingTimeout},
	} {
		if d.d < 0 {
			return fmt.Errorf("negative %s %v", d.what, d.d)
		}
	}
	switch {
	case i.NoTimeout && i.Timeout != 0:
		return fmt.Errorf("idle timeout %v under NoTimeout", i.Timeout)
	case i.PingTimeout > 0 && i.Ping == 0 && i.RequestPing == 0:
		return errors.New("idle ping timeout without an idle ping")
	}
	if p := i.H1Required; p != nil && (p.Unused <= 0 || p.Used <= 0 || p.MaxUnanswered < 0) {
		return fmt.Errorf("pings after HTTP_1_1_REQUIRED %+v are not positive", *p)
	}
	return nil
}

// validateWindowSize checks that StreamWindowSize raises the window, and that its two
// updates keep it below 2^31.
func (h *H2Stack) validateWindowSize() error {
	target := int64(h.StreamWindowSize)
	if target == 0 {
		return nil
	}
	own := h.initialWindow()
	if h.StreamWindowIncrement > 0 {
		return errors.New("both a stream window increment and a stream window size")
	}
	if target <= max(own, _initialWindow) {
		return fmt.Errorf("stream window size %d does not raise the initial window", target)
	}
	if own+2*(target-min(own, _initialWindow)) > _maxWindow {
		return fmt.Errorf("stream window size %d grows a stream's window past 2^31-1", target)
	}
	return nil
}

func (g GoAwayPolicy) validateDebug() error {
	switch {
	case g.CloseDebug != "" && g.OnClose == CloseQuiet:
		return errors.New("GOAWAY close debug data under CloseQuiet, which writes no GOAWAY")
	case len(g.CloseDebug) > _maxGoAwayDebug:
		return fmt.Errorf("GOAWAY close debug data of %d bytes is above %d", len(g.CloseDebug),
			_maxGoAwayDebug)
	}
	seen := make(map[ConnErrorCause]bool, len(g.Rules))
	for _, r := range g.Rules {
		if seen[r.Cause] {
			return fmt.Errorf("error rule for cause %d appears twice", r.Cause)
		}
		seen[r.Cause] = true
		if err := r.validate(g.OnError); err != nil {
			return fmt.Errorf("error rule for cause %d: %w", r.Cause, err)
		}
	}
	return nil
}

func (r ErrorRule) validate(onError ErrorAction) error {
	writes := r.Code != 0 || r.Debug != ""
	switch {
	case r.Cause < CauseFrameSize || r.Cause > CausePingTimeout:
		return errors.New("unknown cause")
	case r.Action < RuleDefault || r.Action > RuleCancel:
		return fmt.Errorf("unknown action %d", r.Action)
	case r.Action == RuleIgnore && !_ignorable[r.Cause]:
		return errors.New("the cause cannot be ignored")
	case r.Action == RuleFatal && r.Cause != CauseStreamWindow &&
		r.Cause != CauseStreamWindowIncrement:
		return errors.New("the cause is a connection error already")
	case writes && r.Action == RuleIgnore:
		return errors.New("a GOAWAY for an ignored cause")
	case writes && r.Action == RuleCancel:
		return errors.New("a code or debug data under RuleCancel, which writes NO_ERROR")
	case r.Action == RuleCancel && onError == ErrorClose:
		return errors.New("RuleCancel under ErrorClose, which writes no GOAWAY")
	case writes && onError == ErrorClose:
		return errors.New("a GOAWAY under ErrorClose, which writes none")
	case len(r.Debug) > _maxGoAwayDebug:
		return fmt.Errorf("debug data of %d bytes is above %d", len(r.Debug), _maxGoAwayDebug)
	}
	return nil
}

// initialWindow is the stack's own SETTINGS_INITIAL_WINDOW_SIZE: the value it sends, or the
// RFC's default.
func (h *H2Stack) initialWindow() int64 {
	for _, s := range h.Settings {
		if s.ID == SettingInitialWindowSize {
			return int64(s.Value)
		}
	}
	return _initialWindow
}

func (s H2Setting) validate() error {
	switch s.ID {
	case SettingEnablePush, SettingEnableConnectProtocol, SettingNoRFC7540Priorities:
		if s.Value > 1 {
			return fmt.Errorf("setting %#x is %d, not 0 or 1", s.ID, s.Value)
		}
	case SettingInitialWindowSize:
		if s.Value > _maxWindow {
			return fmt.Errorf("initial window size %d is above 2^31-1", s.Value)
		}
	case SettingMaxFrameSize:
		if s.Value < _minFrameSize || s.Value > _maxFrameSize {
			return fmt.Errorf("max frame size %d is not in 2^14..2^24-1", s.Value)
		}
	}
	return nil
}

func (p H2PriorityFrame) validate() error {
	switch {
	case p.StreamID == 0 || p.StreamID > _maxStreamID:
		return fmt.Errorf("PRIORITY frame on stream %d", p.StreamID)
	case p.Priority.StreamDep > _maxStreamID:
		return fmt.Errorf("PRIORITY frame depends on stream %d", p.Priority.StreamDep)
	case p.Priority.StreamDep == p.StreamID:
		return fmt.Errorf("PRIORITY frame makes stream %d depend on itself", p.StreamID)
	}
	return nil
}

func validPseudoOrder(order [4]PseudoHeader) error {
	var seen [PseudoPath + 1]bool
	for _, p := range order {
		if p < PseudoMethod || p > PseudoPath || seen[p] {
			return fmt.Errorf("pseudo order %v is not a permutation of the four", order)
		}
		seen[p] = true
	}
	return nil
}

func (p HPACKPolicy) validate() error {
	switch {
	case p.Huffman < HuffmanNever || p.Huffman > HuffmanAlways:
		return fmt.Errorf("unknown huffman mode %d", p.Huffman)
	case p.Insert < InsertNone || p.Insert > InsertAll:
		return fmt.Errorf("unknown insert mode %d", p.Insert)
	case p.Literal < NameMatching || p.Literal > NameLast:
		return fmt.Errorf("unknown literal name %d", p.Literal)
	case p.MaxEntryPercent > 100:
		return fmt.Errorf("max entry of %d percent of the table", p.MaxEntryPercent)
	case p.IndexStatic&^_staticIndexes != 0:
		return fmt.Errorf("static set %#x holds an index outside 1..61", uint64(p.IndexStatic))
	}
	for _, name := range p.Never {
		if !isToken(name) || strings.ToLower(name) != name {
			return fmt.Errorf("never-indexed name %q is not a lowercase token", name)
		}
	}
	for _, name := range p.NoIndex {
		if bare := strings.TrimPrefix(name, ":"); !isToken(bare) || strings.ToLower(bare) != bare {
			return fmt.Errorf("unindexed name %q is not a lowercase token", name)
		}
	}
	return nil
}

func (p *RTTProbe) validate() error {
	switch {
	case p.Burst < 0:
		return fmt.Errorf("ping burst %d is negative", p.Burst)
	case p.Interval <= 0:
		return fmt.Errorf("ping interval %v is not positive", p.Interval)
	case p.Payload < PayloadCountDown || p.Payload > PayloadZero:
		return fmt.Errorf("unknown ping payload %d", p.Payload)
	}
	return nil
}

// Clone returns a deep copy of s, so that edits to either never reach the other.
func (s HTTPStack) Clone() HTTPStack {
	s.H1.Headers = slices.Clone(s.H1.Headers)
	s.H1.BodyHeaders = slices.Clone(s.H1.BodyHeaders)
	s.H1.Connect = slices.Clone(s.H1.Connect)
	s.Conn.Retry.ConnErrorCauses = slices.Clone(s.Conn.Retry.ConnErrorCauses)
	s.Conn.LongKeepAlive = clonePtr(s.Conn.LongKeepAlive)
	s.Expect = clonePtr(s.Expect)
	s.WebSocket = s.WebSocket.clone()
	if s.H2 != nil {
		h2 := *s.H2
		h2.Settings = slices.Clone(h2.Settings)
		h2.PriorityFrames = slices.Clone(h2.PriorityFrames)
		h2.Priority = clonePtr(h2.Priority)
		h2.Headers = slices.Clone(h2.Headers)
		h2.BodyHeaders = slices.Clone(h2.BodyHeaders)
		h2.HPACK.Never = slices.Clone(h2.HPACK.Never)
		h2.HPACK.NoIndex = slices.Clone(h2.HPACK.NoIndex)
		h2.Flow.Growth = clonePtr(h2.Flow.Growth)
		h2.Ping = clonePtr(h2.Ping)
		h2.GoAway.Rules = slices.Clone(h2.GoAway.Rules)
		h2.Idle = clonePtr(h2.Idle)
		if h2.Idle != nil {
			h2.Idle.H1Required = clonePtr(h2.Idle.H1Required)
		}
		s.H2 = &h2
	}
	return s
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
