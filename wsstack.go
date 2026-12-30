package wiredin

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
)

// WebSocketStack is how the client opens a WebSocket (RFC 6455) and speaks on it. Its zero
// value opens one on a connection of its own, with the headers the RFC asks for after the
// caller's, sends each message in one frame and never compresses.
type WebSocketStack struct {
	// Headers is the template of the HTTP/1.1 request that opens it, which can compute
	// Sec-WebSocket-Key and, from the URL, Origin. Upgrade, Connection, Sec-WebSocket-Key and
	// Sec-WebSocket-Version go last when it does not name them.
	Headers HeaderTemplate
	// Redirects is how many redirects of the opening request it follows (Safari); 0 hands the
	// first to the caller.
	Redirects int
	// RedirectHeaders is Headers for a request that follows one, over HTTP/1.1; empty: Headers.
	RedirectHeaders HeaderTemplate
	// PlainRedirectHeaders is RedirectHeaders over ws; empty: RedirectHeaders.
	PlainRedirectHeaders HeaderTemplate
	// H2 is how it opens one on a stream of an HTTP/2 connection whose server allows that (RFC
	// 8441); nil, or without HTTPStack.H2: never. Any other WebSocket gets a new connection of
	// its own.
	H2 *WebSocketH2
	// NoALPN has the hello of that connection offer no protocol (.NET, curl). False offers
	// http/1.1 alone.
	NoALPN bool
	// NoCertCompression leaves compress_certificate out of that hello (Firefox).
	NoCertCompression bool
	// Queue is which WebSockets with a connection of their own wait while another is opening, as
	// RFC 6455 4.1 asks. It goes by the host's name or pinned addresses, and by the proxy.
	Queue WebSocketQueue
	// QueueDelay is how long after one opened, or failed to, the next starts (Chrome).
	QueueDelay time.Duration

	// FragmentRing cuts messages into frames where a ring buffer of this many octets, which
	// holds every message in turn, wraps around (Chrome); 0 never does.
	FragmentRing int
	// FragmentAbove spares messages of up to this many octets from FragmentRing, which still
	// counts them (Chrome).
	FragmentAbove int
	// HeaderApart writes the header of a frame whose payload is longer than this many octets on
	// its own (Firefox, OkHttp); 0 never does.
	HeaderApart int
	// WriteMax is the most octets one write to an HTTP/1.1 connection carries (OkHttp); 0 has no
	// limit.
	WriteMax int
	// DeflateMin leaves a message shorter than this many octets uncompressed where
	// permessage-deflate is on (OkHttp, Firefox).
	DeflateMin int
	// DeflateSmaller leaves a message uncompressed that would not shrink, when the server had the
	// client compress each message on its own (Firefox).
	DeflateSmaller bool
	// DeflateShrinks is DeflateSmaller whatever the server had the client do. A message left
	// uncompressed clears what the compressor may refer back to (Safari).
	DeflateShrinks bool
	// AnswerInPieces writes the frames that answer the server, or tell it of its fault, in
	// pieces: the header, the mask, and the payload, with a Close's code apart from its reason
	// over HTTP/1.1 (Safari). Over HTTP/2 each piece is a DATA frame.
	AnswerInPieces bool
	// PongEvery sends an empty Pong that answers nothing this often (.NET); 0 sends none.
	PongEvery time.Duration

	// AppCloses leaves the server's Close unanswered until the caller closes (.NET, OkHttp,
	// curl). False answers it at once with the same code and reason, as browsers do.
	AppCloses bool
	// CloseTimeout is how long the server may take to answer our Close; 0 has no limit.
	CloseTimeout time.Duration
	// HangupTimeout is how long, once both sides sent a Close, the server may take to end the
	// connection, which is its part (RFC 6455 7.1.1); 0 ends it at once (OkHttp).
	HangupTimeout time.Duration
	// OnFault is what the client tells a server that broke the protocol before it hangs up. Over
	// HTTP/2 it only ends the stream, or the connection (WebSocketH2.FaultEndsConn).
	OnFault FaultReport
	// SilentFaults are the faults after which it hangs up without OnFault's Close (Safari).
	SilentFaults []WebSocketFault
	// UTF8AtOnce finds FaultUTF8 at the first octet that breaks an uncompressed text message
	// (Chrome). False checks the message once it is whole.
	UTF8AtOnce bool
	// BadCloseCodes are the codes of a server's Close that are a FaultCloseCode. Any other is
	// taken, and echoed unless AppCloses. nil: those RFC 6455 7.4 forbids.
	BadCloseCodes []int
	// CloseCodes are, in place of BadCloseCodes, the codes below 3000 that are not a fault; nor
	// are 3000 to 4999 (Safari).
	CloseCodes []int
	// BadCodeUnanswered takes a Close whose code would be a fault as one without a code, and
	// hangs up without answering it (Safari).
	BadCodeUnanswered bool
	// Ignores are the faults that do not end the WebSocket.
	Ignores []WebSocketFault
}

// WebSocketH2 is how the client opens a WebSocket on an HTTP/2 stream.
type WebSocketH2 struct {
	Headers  HeaderTemplate // as WebSocketStack.Headers, in lowercase and without a key
	Priority *H2Priority    // the HEADERS PRIORITY data; nil: H2Stack.Priority
	DataMax  int            // the most octets a DATA frame carries; 0: the server's limit
	// EndStream sets END_STREAM on the DATA frame of the client's Close (Chrome). False leaves
	// the stream half open, and ends it with RST_STREAM(CANCEL) if the server does not.
	EndStream bool
	// Resets ends every stream with RST_STREAM(NO_ERROR), also one the server ended, and one
	// that opened no WebSocket (Safari).
	Resets bool
	// Remembers opens a new HTTP/2 connection for a WebSocket to an origin that allowed them
	// before (Firefox). False uses only one that is already open.
	Remembers bool
	// FaultEndsConn ends the whole connection, other streams included, when the server breaks
	// the protocol (Firefox). False ends the stream with RST_STREAM(CANCEL), or as Resets says.
	FaultEndsConn bool
}

// WebSocketQueue is which WebSockets open one at a time.
type WebSocketQueue int

const (
	QueueNone WebSocketQueue = iota // none, all open at once
	QueuePort                       // those to one host and port (Chrome)
	QueueHost                       // those to one host, whatever the port (Firefox)
)

// FaultReport is what the client sends when it finds the server broke RFC 6455.
type FaultReport int

const (
	FaultSilent   FaultReport = iota // nothing (Firefox, OkHttp)
	FaultCode                        // a Close with the RFC's code (.NET)
	FaultReason                      // a Close with 1002 and Chrome's words for most faults
	FaultProtocol                    // a Close with 1002, whatever the fault (Safari)
)

// WebSocketFault is a way for the server to break RFC 6455.
type WebSocketFault int

const (
	FaultMasked       WebSocketFault = iota + 1 // a masked frame
	FaultReserved                               // a reserved bit no extension defines
	FaultOpcode                                 // a reserved opcode
	FaultControl                                // a control frame that is fragmented or above 125 octets
	FaultLength                                 // a length in more octets than it needs
	FaultContinuation                           // a continuation frame of no message
	FaultUnfinished                             // a message inside another one
	FaultUTF8                                   // a text message that is not UTF-8
	// FaultCloseCode is a Close whose code or length RFC 6455 forbids. Ignored, it counts as a
	// Close without a code.
	FaultCloseCode
	FaultDeflate // a compressed message that does not decompress
)

func (w *WebSocketStack) validate() error {
	switch {
	case w == nil:
		return nil
	case w.Redirects < 0:
		return fmt.Errorf("negative number of redirects %d", w.Redirects)
	case w.Redirects == 0 && len(w.RedirectHeaders)+len(w.PlainRedirectHeaders) > 0:
		return errors.New("headers for a redirect that it does not follow")
	case w.FragmentRing < 0:
		return fmt.Errorf("negative fragment ring %d", w.FragmentRing)
	case w.FragmentAbove < 0 || w.FragmentAbove > 0 && w.FragmentRing == 0:
		return fmt.Errorf("fragments above %d octets of a ring of %d", w.FragmentAbove, w.FragmentRing)
	case w.HeaderApart < 0:
		return fmt.Errorf("negative payload length %d for a header apart", w.HeaderApart)
	case w.WriteMax < 0:
		return fmt.Errorf("negative write limit %d", w.WriteMax)
	case w.DeflateMin < 0:
		return fmt.Errorf("negative least length to compress %d", w.DeflateMin)
	case (w.DeflateSmaller || w.DeflateShrinks) && w.FragmentRing > 0:
		return errors.New("DeflateSmaller or DeflateShrinks with a fragment ring, which sends before it knows")
	case w.Queue < QueueNone || w.Queue > QueueHost:
		return fmt.Errorf("unknown queue %d", w.Queue)
	case w.QueueDelay > 0 && w.Queue == QueueNone:
		return errors.New("a queue delay without a queue")
	case w.PongEvery < 0, w.CloseTimeout < 0, w.HangupTimeout < 0, w.QueueDelay < 0:
		return errors.New("a negative duration")
	case w.OnFault < FaultSilent || w.OnFault > FaultProtocol:
		return fmt.Errorf("unknown fault report %d", w.OnFault)
	}
	for _, c := range slices.Concat(w.BadCloseCodes, w.CloseCodes) {
		if c < 0 || c > math.MaxUint16 {
			return fmt.Errorf("close code %d does not fit in a Close", c)
		}
	}
	for _, f := range w.SilentFaults {
		if f < FaultMasked || f > FaultDeflate {
			return fmt.Errorf("unknown fault %d", f)
		}
	}
	for _, f := range w.Ignores {
		switch {
		case f < FaultMasked || f > FaultDeflate:
			return fmt.Errorf("unknown fault %d", f)
		case f != FaultMasked && f != FaultLength && f != FaultUTF8 && f != FaultCloseCode:
			return fmt.Errorf("fault %d cannot be ignored", f)
		}
	}
	if err := w.Headers.validate(false); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	if err := w.RedirectHeaders.validate(false); err != nil {
		return fmt.Errorf("redirect headers: %w", err)
	}
	if err := w.PlainRedirectHeaders.validate(false); err != nil {
		return fmt.Errorf("plain redirect headers: %w", err)
	}
	if w.H2 == nil {
		return nil
	}
	if w.H2.DataMax < 0 {
		return fmt.Errorf("h2: negative DATA limit %d", w.H2.DataMax)
	}
	if w.H2.EndStream && w.H2.Resets {
		return errors.New("h2: a Close both ends the stream and leaves it to a reset")
	}
	if err := w.H2.Headers.validate(true); err != nil {
		return fmt.Errorf("h2 headers: %w", err)
	}
	return nil
}

func (w *WebSocketStack) clone() *WebSocketStack {
	w = clonePtr(w)
	if w == nil {
		return nil
	}
	w.Headers = slices.Clone(w.Headers)
	w.RedirectHeaders = slices.Clone(w.RedirectHeaders)
	w.PlainRedirectHeaders = slices.Clone(w.PlainRedirectHeaders)
	w.Ignores = slices.Clone(w.Ignores)
	w.BadCloseCodes = slices.Clone(w.BadCloseCodes)
	w.CloseCodes = slices.Clone(w.CloseCodes)
	w.SilentFaults = slices.Clone(w.SilentFaults)
	w.H2 = clonePtr(w.H2)
	if w.H2 != nil {
		w.H2.Headers = slices.Clone(w.H2.Headers)
		w.H2.Priority = clonePtr(w.H2.Priority)
	}
	return w
}

// chromeWebSocket is Chrome 159's, as the lab's page opened them (lab/wsprobe).
//
// Chrome opened a WebSocket on an open HTTP/2 connection whose server had enabled extended
// CONNECT, and else on a connection of its own, also to an origin that had enabled it before.
// It compresses every message, an empty one too. Its Mojo pipe of 131000 octets decides where a
// long message is cut: 300000 octets after 70510 went out as 60490, 131000 and 108510, where
// 65536 octets went out whole and 65537 did not. When the network process falls behind, it cuts
// at the octets it has. Compressed fragments then carry
// what the encoder gave out so far.
//
// It waited 60 s for a Close, and 2 s for the server to close the connection after it.
func chromeWebSocket() *WebSocketStack {
	return &WebSocketStack{
		Headers: browserTemplate(HeaderTemplate{
			{Name: "Host", Kind: FieldComputed, Pin: true},
			{Name: "Connection", Value: "Upgrade", Kind: FieldDefault, Pin: true},
			{Name: "Pragma", Value: "no-cache", Kind: FieldDefault, Pin: true},
			{Name: "Cache-Control", Value: "no-cache", Kind: FieldDefault, Pin: true},
			{Name: "User-Agent", Value: _chromeUA, Kind: FieldDefault, Pin: true},
			{Name: "Upgrade", Value: "websocket", Kind: FieldDefault, Pin: true},
			{Name: "Origin", Kind: FieldComputed, Pin: true},
			{Name: "Sec-WebSocket-Version", Value: "13", Kind: FieldDefault, Pin: true},
			{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
			{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
			{Name: "Cookie", Kind: FieldCaller},
			{Kind: FieldCaller},
			{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
			{
				Name:  "Sec-WebSocket-Extensions",
				Value: "permessage-deflate; client_max_window_bits",
				Kind:  FieldDefault, Pin: true,
			},
			{Name: "Sec-WebSocket-Protocol", Kind: FieldCaller},
		}),
		Queue:         QueuePort,
		QueueDelay:    10 * time.Millisecond,
		UTF8AtOnce:    true,
		BadCloseCodes: []int{1005, 1006, 1015},
		H2: &WebSocketH2{
			Headers: HeaderTemplate{
				{Name: "pragma", Value: "no-cache", Kind: FieldDefault, Pin: true},
				{Name: "cache-control", Value: "no-cache", Kind: FieldDefault, Pin: true},
				{Name: "user-agent", Value: _chromeUA, Kind: FieldDefault, Pin: true},
				{Name: "origin", Kind: FieldComputed, Pin: true},
				{Name: "sec-websocket-version", Value: "13", Kind: FieldDefault, Pin: true},
				{Name: "accept-encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Name: "accept-language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "cookie", Kind: FieldCaller},
				{Kind: FieldCaller},
				{
					Name:  "sec-websocket-extensions",
					Value: "permessage-deflate; client_max_window_bits",
					Kind:  FieldDefault, Pin: true,
				},
				{Name: "sec-websocket-protocol", Kind: FieldCaller},
			},
			Priority:  &H2Priority{Exclusive: true, Weight: 146},
			DataMax:   16375,
			EndStream: true,
		},
		FragmentRing:  131000,
		FragmentAbove: 1 << 16,
		CloseTimeout:  time.Minute,
		HangupTimeout: 2 * time.Second,
		OnFault:       FaultReason,
	}
}

// firefoxWebSocket is Firefox 161's, as the lab's page opened them (lab/wsprobe).
//
// Once an origin enabled extended CONNECT, Firefox opened its WebSockets over HTTP/2, on a new
// connection when none was open. The hello of a WebSocket's own connection lacked
// compress_certificate, which its others have. It never fragments. It hung up on a broken rule
// with no Close, over HTTP/2 on the whole connection, but took masked frames, and a Close with a code it must not carry as one with
// none.
//
// It waited 20 s for a Close, and 1 s for the server to close the connection after it.
func firefoxWebSocket() *WebSocketStack {
	return &WebSocketStack{
		Headers: browserTemplate(HeaderTemplate{
			{Name: "Host", Kind: FieldComputed, Pin: true},
			{Name: "User-Agent", Value: _firefoxUA, Kind: FieldDefault, Pin: true},
			{Name: "Accept", Value: "*/*", Kind: FieldDefault, Pin: true},
			{Name: "Accept-Language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
			{Name: "Accept-Encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
			{Kind: FieldCaller},
			{Name: "Sec-WebSocket-Version", Value: "13", Kind: FieldDefault, Pin: true},
			{Name: "Origin", Kind: FieldComputed, Pin: true},
			{Name: "Sec-WebSocket-Protocol", Kind: FieldCaller},
			{Name: "Sec-WebSocket-Extensions", Value: "permessage-deflate", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
			{Name: "Connection", Value: "Upgrade", Kind: FieldDefault, Pin: true},
			{Name: "Cookie", Kind: FieldCaller},
			{Name: "Sec-Fetch-Dest", Value: "empty", Kind: FieldDefault, Pin: true},
			{Name: "Sec-Fetch-Mode", Value: "websocket", Kind: FieldDefault, Pin: true},
			{Name: "Sec-Fetch-Site", Value: "same-origin", Kind: FieldDefault, Pin: true},
			{Name: "Pragma", Value: "no-cache", Kind: FieldDefault, Pin: true},
			{Name: "Cache-Control", Value: "no-cache", Kind: FieldDefault, Pin: true},
			{Name: "Upgrade", Value: "websocket", Kind: FieldDefault, Pin: true},
		}),
		Queue:         QueueHost,
		BadCloseCodes: []int{0, 1005, 1006, 1015},
		H2: &WebSocketH2{
			Headers: HeaderTemplate{
				{Name: "user-agent", Value: _firefoxUA, Kind: FieldDefault, Pin: true},
				{Name: "accept", Value: "*/*", Kind: FieldDefault, Pin: true},
				{Name: "accept-language", Value: "en-US,en;q=0.9", Kind: FieldDefault, Pin: true},
				{Name: "accept-encoding", Value: "gzip, deflate, br, zstd", Kind: FieldDefault, Pin: true},
				{Kind: FieldCaller},
				{Name: "sec-websocket-version", Value: "13", Kind: FieldDefault, Pin: true},
				{Name: "origin", Kind: FieldComputed, Pin: true},
				{Name: "sec-websocket-protocol", Kind: FieldCaller},
				{Name: "sec-websocket-extensions", Value: "permessage-deflate", Kind: FieldDefault, Pin: true},
				{Name: "cookie", Kind: FieldCaller},
				{Name: "sec-fetch-dest", Value: "empty", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-mode", Value: "websocket", Kind: FieldDefault, Pin: true},
				{Name: "sec-fetch-site", Value: "same-origin", Kind: FieldDefault, Pin: true},
				{Name: "pragma", Value: "no-cache", Kind: FieldDefault, Pin: true},
				{Name: "cache-control", Value: "no-cache", Kind: FieldDefault, Pin: true},
			},
			Priority:  &H2Priority{Weight: 21},
			DataMax:   16000,
			Remembers: true,

			FaultEndsConn: true,
		},
		NoCertCompression: true,
		HeaderApart:       1000,
		DeflateMin:        1,
		DeflateSmaller:    true,
		CloseTimeout:      20 * time.Second,
		HangupTimeout:     time.Second,
		Ignores:           []WebSocketFault{FaultMasked, FaultCloseCode},
	}
}

// safariWebSocket is Safari 27.2's, on iOS, as the lab's page opened them on a phone
// (lab/wsprobe/device.html).
//
// Safari opened a WebSocket on an open HTTP/2 connection whose server had enabled extended
// CONNECT, and else on a connection of its own. Whether it opens an HTTP/2 connection for one to
// an origin that allowed them before was not measured. Its headers leave in the dictionary's
// order, as safariHTTP's do, set in one that gives all four orders the captures hold. Over plain HTTP it sent no Sec-Fetch headers and accepted gzip and
// deflate alone.
//
// It writes a message whole, and an answer in pieces. It says 1002 to a server that breaks the
// protocol, but nothing to one that writes a length in too many octets. It hung up on a Close
// whose code it does not take, with no answer, and gave the page 1005 for it. The codes it takes
// below 3000 are those a server may send of Apple's NSURLSessionWebSocketTask.CloseCode.
//
// It compressed a message, text or binary, when that made it shorter, 16 octets of text to 15 but
// not 15 to 15. After one it left alone, the next referred to nothing before it.
//
// It waited 5.3 s for a Close, and hung up itself after it. It ended every HTTP/2 stream with
// RST_STREAM(NO_ERROR), in one record with its answer to a Close, and as the only answer to a
// broken rule.
func safariWebSocket() *WebSocketStack {
	hashed := func(f TemplateField) TemplateField {
		f.Hashed = true
		return f
	}
	value := func(name, v string) TemplateField {
		return TemplateField{Name: name, Value: v, Kind: FieldDefault, Pin: true}
	}
	headers := browserTemplate(HeaderTemplate{
		{Name: "Host", Kind: FieldComputed, Pin: true},
		{Kind: FieldCaller, Hashed: true},
		hashed(TemplateField{Name: "Origin", Kind: FieldComputed, Pin: true}),
		hashed(value("User-Agent", _safariUA)),
		hashed(value("Pragma", "no-cache")),
		hashed(value("Cache-Control", "no-cache")),
		hashed(TemplateField{Name: "Sec-WebSocket-Protocol", Kind: FieldCaller}),
		hashed(value("Sec-WebSocket-Version", "13")),
		hashed(value("Sec-WebSocket-Extensions", "permessage-deflate")),
		hashed(value("Sec-Fetch-Site", "same-origin")),
		hashed(value("Sec-Fetch-Mode", "websocket")),
		hashed(value("Sec-Fetch-Dest", "websocket")),
		value("Accept", "*/*"),
		value("Accept-Language", "en-US,en;q=0.9"),
		value("Priority", "u=3, i"),
		value("Accept-Encoding", "gzip, deflate, br, zstd"),
		{Name: "Cookie", Kind: FieldCaller},
	})
	last := HeaderTemplate{
		{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
		value("Connection", "Upgrade"),
		value("Upgrade", "websocket"),
	}
	// A request that follows a redirect had every name but the last in the dictionary, set in the
	// order the one before it left.
	redirect := browserTemplate(HeaderTemplate{
		{Name: "Host", Kind: FieldComputed, Pin: true},
		{Kind: FieldCaller, Hashed: true},
		hashed(TemplateField{Name: "Origin", Kind: FieldComputed, Pin: true}),
		hashed(value("Pragma", "no-cache")),
		hashed(value("Sec-Fetch-Site", "same-origin")),
		hashed(TemplateField{Name: "Sec-WebSocket-Protocol", Kind: FieldCaller}),
		hashed(value("Sec-WebSocket-Version", "13")),
		hashed(value("Sec-Fetch-Mode", "websocket")),
		hashed(value("User-Agent", _safariUA)),
		hashed(value("Sec-WebSocket-Extensions", "permessage-deflate")),
		hashed(value("Cache-Control", "no-cache")),
		hashed(value("Sec-Fetch-Dest", "websocket")),
		hashed(value("Accept", "*/*")),
		hashed(value("Accept-Language", "en-US,en;q=0.9")),
		hashed(value("Priority", "u=3, i")),
		value("Accept-Encoding", "gzip, deflate, br, zstd"),
		{Name: "Cookie", Kind: FieldCaller},
	})
	// Without the Sec-Fetch names the dictionary is smaller and other names collide. This is the
	// order after one redirect; each further one moved up to four names.
	plainRedirect := browserTemplate(HeaderTemplate{
		{Name: "Host", Kind: FieldComputed, Pin: true},
		{Kind: FieldCaller, Hashed: true},
		hashed(value("Accept", "*/*")),
		hashed(TemplateField{Name: "Origin", Kind: FieldComputed, Pin: true}),
		hashed(value("Pragma", "no-cache")),
		hashed(value("Accept-Language", "en-US,en;q=0.9")),
		hashed(value("User-Agent", _safariUA)),
		hashed(value("Cache-Control", "no-cache")),
		hashed(value("Sec-WebSocket-Extensions", "permessage-deflate")),
		hashed(value("Priority", "u=3, i")),
		hashed(TemplateField{Name: "Sec-WebSocket-Protocol", Kind: FieldCaller}),
		hashed(value("Sec-WebSocket-Version", "13")),
		value("Accept-Encoding", "gzip, deflate, br, zstd"),
		{Name: "Cookie", Kind: FieldCaller},
	})
	return &WebSocketStack{
		Headers:              slices.Concat(headers, last),
		Redirects:            20,
		RedirectHeaders:      slices.Concat(redirect, last),
		PlainRedirectHeaders: slices.Concat(plainRedirect, last),
		H2:                   &WebSocketH2{Headers: h2Template(headers), DataMax: 16374, Resets: true},
		Queue:                QueuePort,
		DeflateShrinks:       true,
		AnswerInPieces:       true,
		CloseTimeout:         5300 * time.Millisecond,
		OnFault:              FaultProtocol,
		SilentFaults:         []WebSocketFault{FaultLength},
		UTF8AtOnce:           true,
		CloseCodes: []int{
			1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1015,
		},
		BadCodeUnanswered: true,
	}
}

// okHTTPWebSocket is OkHttp 4.11's newWebSocket, which speaks HTTP/1.1 alone. Okio hands a
// frame to the socket in segments of 8 KiB, and a payload that fits in one with its header
// joins it. OkHttp compresses messages of 1024 octets and more, cancels the connection on a
// broken rule, and from source gives the server 60 s to answer a Close
// (CANCEL_AFTER_CLOSE_MILLIS).
func okHTTPWebSocket(userAgent string) *WebSocketStack {
	return &WebSocketStack{
		Headers: HeaderTemplate{
			{Kind: FieldCaller},
			{Name: "Upgrade", Value: "websocket", Kind: FieldDefault, Pin: true},
			{Name: "Connection", Value: "Upgrade", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
			{Name: "Sec-WebSocket-Version", Value: "13", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Extensions", Value: "permessage-deflate", Kind: FieldDefault, Pin: true},
			{Name: "Host", Kind: FieldComputed},
			{Name: "Accept-Encoding", Value: "gzip", Kind: FieldDefault},
			{Name: "User-Agent", Value: userAgent, Kind: FieldDefault},
		},
		HeaderApart:  8184,
		WriteMax:     8192,
		DeflateMin:   1024,
		AppCloses:    true,
		CloseTimeout: time.Minute,
		Ignores:      []WebSocketFault{FaultLength, FaultUTF8},
	}
}

// dotNetWebSocket is .NET 10's ClientWebSocket, which offers no protocol in its hello and no
// compression unless the app asks for it with DangerousDeflateOptions, as a
// Sec-WebSocket-Extensions header does here. It sent an empty Pong after 30 s, and waited 1 s
// for the server to close the connection after both Closes.
func dotNetWebSocket() *WebSocketStack {
	return &WebSocketStack{
		Headers: HeaderTemplate{
			{Name: "Host", Kind: FieldComputed, Pin: true},
			{Kind: FieldCaller},
			{Name: "Connection", Value: "Upgrade", Kind: FieldDefault, Pin: true},
			{Name: "Upgrade", Value: "websocket", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
			{Name: "Sec-WebSocket-Version", Value: "13", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Protocol", Kind: FieldCaller},
			{Name: "Sec-WebSocket-Extensions", Kind: FieldCaller},
		},
		NoALPN:        true,
		PongEvery:     30 * time.Second,
		AppCloses:     true,
		HangupTimeout: time.Second,
		OnFault:       FaultCode,
		Ignores:       []WebSocketFault{FaultLength},
	}
}

// curlWebSocket is curl 8.23's, which offers no protocol in its hello and no compression. It
// hung up on a broken rule of framing, but took long lengths, bad UTF-8 and any Close.
func curlWebSocket(userAgent string) *WebSocketStack {
	return &WebSocketStack{
		Headers: HeaderTemplate{
			{Name: "Host", Kind: FieldComputed, Pin: true},
			{Name: "User-Agent", Value: userAgent, Kind: FieldDefault, Pin: true},
			{Name: "Accept", Value: "*/*", Kind: FieldDefault},
			{Name: "Cookie", Kind: FieldCaller},
			{Name: "Upgrade", Value: "websocket", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Version", Value: "13", Kind: FieldDefault, Pin: true},
			{Name: "Sec-WebSocket-Key", Kind: FieldComputed, Pin: true},
			{Kind: FieldCaller},
			{Name: "Connection", Value: "Upgrade", Kind: FieldDefault, Pin: true},
		},
		NoALPN:    true,
		AppCloses: true,
		Ignores:   []WebSocketFault{FaultLength, FaultUTF8, FaultCloseCode},
	}
}
