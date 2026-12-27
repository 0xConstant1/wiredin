package h1

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

var (
	_slot = wiredin.TemplateField{Kind: wiredin.FieldCaller}
	_host = wiredin.TemplateField{Name: "Host", Kind: wiredin.FieldComputed}
	_cl   = wiredin.TemplateField{Name: "Content-Length", Kind: wiredin.FieldComputed}

	_dotnet = wiredin.H1Stack{Headers: wiredin.HeaderTemplate{_host, _slot, _cl}}
	_urllib = wiredin.H1Stack{Headers: wiredin.HeaderTemplate{
		{Name: "Accept-Encoding", Value: "identity", Kind: wiredin.FieldDefault},
		_host,
		_slot,
		{Name: "Connection", Value: "close", Kind: wiredin.FieldDefault},
	}}
)

func fields(kv ...string) []wiredin.HeaderField {
	out := make([]wiredin.HeaderField, 0, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		out = append(out, wiredin.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

func bodyOf(s string) wire.BodyFunc {
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
}

// scriptConn is a server that answers with r and records each write the client makes.
// After okWrites writes, writes fail with writeErr when it is set.
type scriptConn struct {
	net.Conn // nil: the methods RoundTrip never calls
	r        io.Reader
	writes   []string
	okWrites int
	writeErr error
	closed   bool
}

func (s *scriptConn) Read(p []byte) (int, error) {
	if s.closed {
		return 0, net.ErrClosed
	}
	return s.r.Read(p)
}

func (s *scriptConn) Write(p []byte) (int, error) {
	if s.writeErr != nil && len(s.writes) >= s.okWrites {
		return 0, s.writeErr
	}
	s.writes = append(s.writes, string(p))
	return len(p), nil
}

// WriteRecords logs records sent in one socket write as one write, "|" between them.
func (s *scriptConn) WriteRecords(records ...[]byte) error {
	parts := make([]string, len(records))
	for i, r := range records {
		parts[i] = string(r)
	}
	_, err := s.Write([]byte(strings.Join(parts, "|")))
	return err
}

func (s *scriptConn) Close() error {
	s.closed = true
	return nil
}

func TestRoundTripWritesHead(t *testing.T) {
	big := strings.Repeat("a", 20000)
	tests := []struct {
		name       string
		giveStack  wiredin.H1Stack
		giveReq    *wire.Request
		wantWrites []string
	}{
		{
			name:      "dotnet get",
			giveStack: _dotnet,
			giveReq: &wire.Request{
				Method: "GET", Authority: "indexer.example", Path: "/api?t=caps",
				Header: fields("User-Agent", "Radarr/6.0", "Accept", "*/*"),
			},
			wantWrites: []string{"GET /api?t=caps HTTP/1.1\r\nHost: indexer.example\r\n" +
				"User-Agent: Radarr/6.0\r\nAccept: */*\r\n\r\n"},
		},
		{
			name:      "dotnet post sends head and body in one write",
			giveStack: _dotnet,
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/p",
				Header: fields("Content-Type", "text/plain"),
				Body:   bodyOf("hello"), ContentLength: 5,
			},
			wantWrites: []string{"POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n" +
				"Content-Length: 5\r\n\r\nhello"},
		},
		{
			name:      "urllib get",
			giveStack: _urllib,
			giveReq: &wire.Request{
				Method: "GET", Authority: "h:8080", Path: "/",
				Header: fields("User-Agent", "Python-urllib/3.14"),
			},
			wantWrites: []string{"GET / HTTP/1.1\r\nAccept-Encoding: identity\r\nHost: h:8080\r\n" +
				"User-Agent: Python-urllib/3.14\r\nConnection: close\r\n\r\n"},
		},
		{
			name:      "empty template is host and the caller's order and case",
			giveStack: wiredin.H1Stack{},
			giveReq: &wire.Request{
				Method: "GET", Authority: "h", Path: "/x",
				Header: fields("x-b", "1", "X-A", "2"),
			},
			wantWrites: []string{"GET /x HTTP/1.1\r\nHost: h\r\nx-b: 1\r\nX-A: 2\r\n\r\n"},
		},
		{
			name: "title case rewrites the caller's names, not the template's",
			giveStack: wiredin.H1Stack{
				Headers: wiredin.HeaderTemplate{
					_host,
					_slot,
					{Name: "x-lib", Value: "1", Kind: wiredin.FieldDefault},
				},
				Case: wiredin.CaseTitle,
			},
			giveReq: &wire.Request{
				Method: "GET", Authority: "h", Path: "/",
				Header: fields("user-agent", "u", "X-API-KEY", "k"),
			},
			wantWrites: []string{"GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: u\r\n" +
				"X-Api-Key: k\r\nx-lib: 1\r\n\r\n"},
		},
		{
			name:      "http/1.0",
			giveStack: wiredin.H1Stack{Version: wiredin.H1Version10},
			giveReq:   &wire.Request{Method: "GET", Authority: "h", Path: "/"},
			wantWrites: []string{
				"GET / HTTP/1.0\r\nHost: h\r\n\r\n",
			},
		},
		{
			name:      "post without a body states length 0",
			giveStack: _dotnet,
			giveReq:   &wire.Request{Method: "POST", Authority: "h", Path: "/"},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n",
			},
		},
		{
			name:      "empty body states length 0",
			giveStack: _dotnet,
			giveReq: &wire.Request{
				Method: "PUT", Authority: "h", Path: "/", Body: bodyOf(""),
			},
			wantWrites: []string{
				"PUT / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n",
			},
		},
		{
			name:      "body apart flushes the head alone",
			giveStack: wiredin.H1Stack{Headers: _dotnet.Headers, BodyWrite: wiredin.BodyApart},
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf("hello"), ContentLength: 5,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n",
				"hello",
			},
		},
		{
			name: "small body merges with the head",
			giveStack: wiredin.H1Stack{
				Headers: _dotnet.Headers, BodyWrite: wiredin.BodyApart, MergeMax: 52,
			},
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf("hello"), ContentLength: 5,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
			},
		},
		{
			name: "body past the limit does not merge",
			giveStack: wiredin.H1Stack{
				Headers: _dotnet.Headers, BodyWrite: wiredin.BodyApart, MergeMax: 51,
			},
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf("hello"), ContentLength: 5,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n", "hello",
			},
		},
		{
			name:      "body record apart writes head and body as records of one write",
			giveStack: wiredin.H1Stack{Headers: _dotnet.Headers, BodyWrite: wiredin.BodyRecordApart},
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf(big), ContentLength: 20000,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 20000\r\n\r\n|" + big[:16384],
				big[16384:],
			},
		},
		{
			name:      "chunked under 1.1 when the length is unknown",
			giveStack: wiredin.H1Stack{},
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf("hello"), ContentLength: -1,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
				"0\r\n\r\n",
			},
		},
		{
			name:      "body with head carries at most 16 KiB",
			giveStack: _dotnet,
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf(big), ContentLength: 20000,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 20000\r\n\r\n" + big[:16384],
				big[16384:],
			},
		},
		{
			name:      "chunked writes chunks of at most 16 KiB",
			giveStack: wiredin.H1Stack{BodyWrite: wiredin.BodyApart},
			giveReq: &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: bodyOf(big), ContentLength: -1,
			},
			wantWrites: []string{
				"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
				"4000\r\n" + big[:16384] + "\r\n",
				"e20\r\n" + big[16384:] + "\r\n",
				"0\r\n\r\n",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader("HTTP/1.1 204 No Content\r\n\r\n")}
			resp, err := New(nc, tt.giveStack).RoundTrip(context.Background(), tt.giveReq, nil)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			if resp.StatusCode != 204 {
				t.Errorf("StatusCode = %d, want 204", resp.StatusCode)
			}
			if !slices.Equal(nc.writes, tt.wantWrites) {
				t.Errorf("writes =\n%q\nwant\n%q", nc.writes, tt.wantWrites)
			}
		})
	}
}

// TestRoundTripTitleCase checks CaseTitle against Python's str.title() of each name.
// TestLabHead checks the named stacks' GET, byte for byte, against their client's capture on
// the lab's port 8476.
func TestLabHead(t *testing.T) {
	tests := []struct {
		stack  string // also the capture's directory under conformance/golden
		caller []wiredin.HeaderField
	}{
		{stack: "chrome-nav", caller: fields("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) "+
			"AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36")},
		{stack: "firefox-nav"},
		{stack: "curl", caller: fields("User-Agent", "lab/curl/h1-close")},
		{stack: "edge", caller: fields("Referer", "https://http-edge.lab:8476/lab/page")},
		{
			stack:  "chrome-android",
			caller: fields("Referer", "https://http-chrome-android.lab:8476/lab/page"),
		},
		{stack: "safari", caller: fields("Referer", "https://http-safari.lab:8476/lab/page")},
	}
	for _, tt := range tests {
		t.Run(tt.stack, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "golden", tt.stack,
				"http", "8476.json"))
			if err != nil {
				t.Fatal(err)
			}
			var capture struct {
				Conns []struct{ Requests []struct{ Head string } }
			}
			if err := json.Unmarshal(b, &capture); err != nil {
				t.Fatal(err)
			}
			stack, ok := wiredin.HTTPStackByName(tt.stack)
			if !ok || len(capture.Conns) == 0 || len(capture.Conns[0].Requests) == 0 {
				t.Fatalf("stack found: %v, capture: %+v", ok, capture)
			}
			nc := &scriptConn{r: strings.NewReader("HTTP/1.1 204 No Content\r\n\r\n")}
			_, err = New(nc, stack.H1).RoundTrip(context.Background(), &wire.Request{
				Method: "GET", Authority: "http-" + tt.stack + ".lab:8476", Path: "/api?t=caps",
				Header: tt.caller,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := strings.Join(nc.writes, ""), capture.Conns[0].Requests[0].Head; got != want {
				t.Errorf("head =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// TestLabPost checks Safari's POST, whose headers it orders otherwise than a GET's, against its
// capture on the lab's port 8477.
func TestLabPost(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "golden", "safari",
		"http", "8477.json"))
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Conns []struct{ Requests []struct{ Head string } }
	}
	if err := json.Unmarshal(b, &capture); err != nil {
		t.Fatal(err)
	}
	stack, ok := wiredin.HTTPStackByName("safari")
	if !ok || len(capture.Conns) == 0 || len(capture.Conns[0].Requests) < 2 {
		t.Fatalf("stack found: %v, capture: %+v", ok, capture)
	}
	body := strings.Repeat("x", 1024)
	nc := &scriptConn{r: strings.NewReader("HTTP/1.1 204 No Content\r\n\r\n")}
	_, err = New(nc, stack.H1).RoundTrip(context.Background(), &wire.Request{
		Method: "POST", Authority: "http-safari.lab:8477", Path: "/api?t=post",
		Header: fields(
			"Referer", "https://http-safari.lab:8477/lab/page",
			"Origin", "https://http-safari.lab:8477",
			"content-type", "application/octet-stream",
		),
		Body: bodyOf(body), ContentLength: int64(len(body)),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{capture.Conns[0].Requests[1].Head, body}; !slices.Equal(nc.writes, want) {
		t.Errorf("writes =\n%q\nwant\n%q", nc.writes, want)
	}
}

func TestRoundTripTitleCase(t *testing.T) {
	tests := []struct {
		give string
		want string
	}{
		{give: "x-api-key", want: "X-Api-Key"},
		{give: "WWW-authenticate", want: "Www-Authenticate"},
		{give: "x2y", want: "X2Y"},
		{give: "2x", want: "2X"},
		{give: "content-MD5", want: "Content-Md5"},
		{give: "ACCEPT", want: "Accept"},
		{give: "user_agent", want: "User_Agent"},
		{give: "a.b", want: "A.B"},
		{give: "x--y", want: "X--Y"},
		{give: "abc'd", want: "Abc'D"},
		{give: "X-Forwarded-For", want: "X-Forwarded-For"},
	}
	for _, tt := range tests {
		t.Run(tt.give, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader("HTTP/1.1 204 No Content\r\n\r\n")}
			req := &wire.Request{
				Method: "GET", Authority: "h", Path: "/", Header: fields(tt.give, "v"),
			}
			c := New(nc, wiredin.H1Stack{Headers: _dotnet.Headers, Case: wiredin.CaseTitle})
			if _, err := c.RoundTrip(context.Background(), req, nil); err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			want := []string{"GET / HTTP/1.1\r\nHost: h\r\n" + tt.want + ": v\r\n\r\n"}
			if !slices.Equal(nc.writes, want) {
				t.Errorf("writes = %q, want %q", nc.writes, want)
			}
			if req.Header[0].Name != tt.give {
				t.Errorf("request header name = %q, want it left as %q", req.Header[0].Name, tt.give)
			}
		})
	}
}

func TestRoundTripHTTP10UnknownLengthWritesNothing(t *testing.T) {
	nc := &scriptConn{r: strings.NewReader("")}
	c := New(nc, wiredin.H1Stack{Version: wiredin.H1Version10})
	req := &wire.Request{
		Method: "POST", Authority: "h", Path: "/", Body: bodyOf("x"), ContentLength: -1,
	}
	_, err := c.RoundTrip(context.Background(), req, nil)
	if !errors.Is(err, errUnknownLength) {
		t.Errorf("err = %v, want errUnknownLength", err)
	}
	if len(nc.writes) != 0 {
		t.Errorf("wrote %q, want nothing", nc.writes)
	}
}

func TestRoundTripReadsResponse(t *testing.T) {
	tests := []struct {
		name         string
		giveStack    wiredin.H1Stack
		giveMethod   string
		giveResponse string
		wantStatus   int
		wantReason   string
		wantProto    wire.Proto
		wantHeader   []wiredin.HeaderField
		wantBody     string
		wantTrailer  []wiredin.HeaderField
		wantReleased bool
		wantOpen     bool
	}{
		{
			name:         "content-length keeps order and case",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-B: 1\r\nx-a:  2 \r\n\r\nhello",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Content-Length", "5", "X-B", "1", "x-a", "2"),
			wantBody:     "hello",
			wantReleased: true,
		},
		{
			name: "chunked with trailers",
			giveResponse: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n" +
				"3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\nX-T: v\r\nx-u: w\r\n\r\n",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Transfer-Encoding", "chunked", "Trailer", "X-T"),
			wantBody:     "hello",
			wantTrailer:  fields("X-T", "v", "x-u", "w"),
			wantReleased: true,
		},
		{
			name:         "unframed body is read to the close",
			giveResponse: "HTTP/1.1 200 OK\r\nServer: s\r\n\r\nhello",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Server", "s"),
			wantBody:     "hello",
		},
		{
			name:         "http/1.0 response is framed but not reused",
			giveResponse: "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP10,
			wantHeader:   fields("Content-Length", "5"),
			wantBody:     "hello",
		},
		{
			name:         "http/1.0 response ignores transfer-encoding",
			giveResponse: "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP10,
			wantHeader:   fields("Transfer-Encoding", "chunked"),
			wantBody:     "5\r\nhello",
		},
		{
			name:         "http/1.0 stack never reuses",
			giveStack:    wiredin.H1Stack{Version: wiredin.H1Version10},
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Content-Length", "2"),
			wantBody:     "hi",
		},
		{
			name:         "connection close from the server",
			giveResponse: "HTTP/1.1 200 OK\r\nConnection: Close\r\nContent-Length: 2\r\n\r\nhi",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Connection", "Close", "Content-Length", "2"),
			wantBody:     "hi",
		},
		{
			name:         "connection close from the template",
			giveStack:    _urllib,
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Content-Length", "2"),
			wantBody:     "hi",
		},
		{
			name: "interim responses are skipped",
			giveResponse: "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </s>\r\n\r\n" +
				"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Content-Length", "2"),
			wantBody:     "hi",
			wantReleased: true,
		},
		{
			name:         "101 is returned with the rest of the connection",
			giveResponse: "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nframes",
			wantStatus:   101,
			wantReason:   "Switching Protocols",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Upgrade", "websocket"),
			wantBody:     "frames",
			wantOpen:     true, // the caller's until it closes the body
		},
		{
			name:         "204 has no body",
			giveResponse: "HTTP/1.1 204 No Content\r\n\r\n",
			wantStatus:   204,
			wantReason:   "No Content",
			wantProto:    wire.ProtoHTTP11,
			wantReleased: true,
		},
		{
			name:         "head response has no body",
			giveMethod:   "HEAD",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Content-Length", "5"),
			wantReleased: true,
		},
		{
			name: "transfer-encoding beats content-length and closes",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n" +
				"2\r\nhi\r\n0\r\n\r\n",
			wantStatus: 200,
			wantReason: "OK",
			wantProto:  wire.ProtoHTTP11,
			wantHeader: fields("Content-Length", "9", "Transfer-Encoding", "chunked"),
			wantBody:   "hi",
		},
		{
			name:         "no reason phrase, bare LF and a folded line",
			giveResponse: "HTTP/1.1 200\nX-F: a\n  b\nContent-Length: 0\n\n",
			wantStatus:   200,
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("X-F", "a b", "Content-Length", "0"),
			wantReleased: true,
		},
		{
			name:         "repeated equal content-lengths",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\nContent-Length: 2\r\n\r\nhi",
			wantStatus:   200,
			wantReason:   "OK",
			wantProto:    wire.ProtoHTTP11,
			wantHeader:   fields("Content-Length", "2, 2", "Content-Length", "2"),
			wantBody:     "hi",
			wantReleased: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader(tt.giveResponse)}
			var released *Conn
			c := New(nc, tt.giveStack)
			req := &wire.Request{Method: cmp.Or(tt.giveMethod, "GET"), Authority: "h", Path: "/"}
			resp, err := c.RoundTrip(context.Background(), req, func(c *Conn) { released = c })
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != tt.wantStatus || resp.Reason != tt.wantReason ||
				resp.Proto != tt.wantProto {
				t.Errorf("status = %d %q proto %d, want %d %q proto %d", resp.StatusCode,
					resp.Reason, resp.Proto, tt.wantStatus, tt.wantReason, tt.wantProto)
			}
			if !slices.Equal(resp.Header, tt.wantHeader) {
				t.Errorf("Header = %q, want %q", resp.Header, tt.wantHeader)
			}
			if string(got) != tt.wantBody {
				t.Errorf("body = %q, want %q", got, tt.wantBody)
			}
			if !slices.Equal(resp.Trailer, tt.wantTrailer) {
				t.Errorf("Trailer = %q, want %q", resp.Trailer, tt.wantTrailer)
			}
			if (released == c) != tt.wantReleased || nc.closed == (tt.wantReleased || tt.wantOpen) {
				t.Errorf("released %v and closed %v, want released %v", released == c,
					nc.closed, tt.wantReleased)
			}
		})
	}
}

func TestRoundTripResponseErrors(t *testing.T) {
	tests := []struct {
		name           string
		giveResponse   string
		wantConnClosed bool
	}{
		{name: "nothing", giveResponse: "", wantConnClosed: true},
		{name: "cut status line", giveResponse: "HTTP/1.1 20"},
		{name: "cut head", giveResponse: "HTTP/1.1 200 OK\r\nA: b\r\n"},
		{name: "not http", giveResponse: "SSH-2.0-OpenSSH\r\n\r\n"},
		{name: "http/2 status line", giveResponse: "HTTP/2.0 200 OK\r\n\r\n"},
		{name: "two-digit status", giveResponse: "HTTP/1.1 099 Odd\r\n\r\n"},
		{name: "space before colon", giveResponse: "HTTP/1.1 200 OK\r\nA : b\r\n\r\n"},
		{name: "fold with no field", giveResponse: "HTTP/1.1 200 OK\r\n b\r\n\r\n"},
		{name: "signed length", giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nhi"},
		{
			name:         "conflicting lengths",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi",
		},
		{
			name:         "head over 1 MiB",
			giveResponse: "HTTP/1.1 200 OK\r\nA: " + strings.Repeat("a", 1<<20) + "\r\n\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader(tt.giveResponse)}
			req := &wire.Request{Method: "GET", Authority: "h", Path: "/"}
			_, err := New(nc, wiredin.H1Stack{}).RoundTrip(context.Background(), req, nil)
			if err == nil {
				t.Fatal("RoundTrip succeeded, want an error")
			}
			if errors.Is(err, wire.ErrConnClosed) != tt.wantConnClosed || !nc.closed {
				t.Errorf("err = %v, closed %v; want ErrConnClosed %v and closed", err,
					nc.closed, tt.wantConnClosed)
			}
		})
	}
}

func TestRoundTripBodyErrors(t *testing.T) {
	tests := []struct {
		name         string
		giveResponse string
		wantErr      error
	}{
		{
			name:         "short length body",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi",
			wantErr:      io.ErrUnexpectedEOF,
		},
		{
			name:         "cut chunked body",
			giveResponse: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
			wantErr:      io.ErrUnexpectedEOF,
		},
		{
			name:         "cut trailer",
			giveResponse: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: y\r\n",
			wantErr:      io.ErrUnexpectedEOF,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader(tt.giveResponse)}
			released := false
			req := &wire.Request{Method: "GET", Authority: "h", Path: "/"}
			resp, err := New(nc, wiredin.H1Stack{}).RoundTrip(context.Background(), req,
				func(*Conn) { released = true })
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_, err = io.ReadAll(resp.Body)
			if !errors.Is(err, tt.wantErr) || released || !nc.closed {
				t.Errorf("err = %v, released %v, closed %v; want %v, closed", err, released,
					nc.closed, tt.wantErr)
			}
		})
	}
}

func TestRoundTripRequestBodyErrors(t *testing.T) {
	errOpen := errors.New("open")
	tests := []struct {
		name     string
		giveBody wire.BodyFunc
		giveLen  int64
		wantErr  error
	}{
		{
			name:     "body does not open again",
			giveBody: func() (io.ReadCloser, error) { return nil, wire.ErrBodyNotReplayable },
			giveLen:  1,
			wantErr:  wire.ErrBodyNotReplayable,
		},
		{
			name:     "open fails",
			giveBody: func() (io.ReadCloser, error) { return nil, errOpen },
			giveLen:  1,
			wantErr:  errOpen,
		},
		{
			name:     "body shorter than its length",
			giveBody: bodyOf("hi"),
			giveLen:  5,
			wantErr:  errShortBody,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader("HTTP/1.1 204 No Content\r\n\r\n")}
			req := &wire.Request{
				Method: "POST", Authority: "h", Path: "/", Body: tt.giveBody,
				ContentLength: tt.giveLen,
			}
			_, err := New(nc, wiredin.H1Stack{}).RoundTrip(context.Background(), req, nil)
			if !errors.Is(err, tt.wantErr) || errors.Is(err, wire.ErrConnClosed) || !nc.closed {
				t.Errorf("err = %v, closed %v; want %v, closed", err, nc.closed, tt.wantErr)
			}
		})
	}
}

// TestRoundTripMarksUnsent checks that only a request whose head never went out is marked
// as unsent.
func TestRoundTripMarksUnsent(t *testing.T) {
	errWrite := errors.New("broken pipe")
	tests := []struct {
		name string
		give *scriptConn
		want bool
	}{
		{name: "head write failed", want: true,
			give: &scriptConn{r: strings.NewReader(""), writeErr: errWrite}},
		{name: "closed before an answer", give: &scriptConn{r: strings.NewReader("")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.give, wiredin.H1Stack{}).RoundTrip(context.Background(), _get, nil)
			_, unsent := errors.AsType[*wire.UnsentError](err)
			if unsent != tt.want || !errors.Is(err, wire.ErrConnClosed) {
				t.Errorf("err = %v, unsent %v; want ErrConnClosed, unsent %v", err, unsent, tt.want)
			}
		})
	}
}

func TestRoundTripEarlyAnswer(t *testing.T) {
	stack := wiredin.H1Stack{Headers: _dotnet.Headers, BodyWrite: wiredin.BodyApart}
	req := &wire.Request{
		Method: "POST", Authority: "h", Path: "/", Body: bodyOf("hello"), ContentLength: 5,
	}

	t.Run("response after a broken body write", func(t *testing.T) {
		nc := &scriptConn{
			r: strings.NewReader(
				"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 2\r\n\r\nno"),
			okWrites: 1,
			writeErr: syscall.EPIPE,
		}
		released := false
		resp, err := New(nc, stack).RoundTrip(context.Background(), req,
			func(*Conn) { released = true })
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		if resp.StatusCode != 413 || string(got) != "no" || err != nil {
			t.Errorf("got %d %q, %v; want 413 \"no\"", resp.StatusCode, got, err)
		}
		if released || !nc.closed {
			t.Errorf("released %v, closed %v; want closed", released, nc.closed)
		}
	})

	t.Run("no response after a broken body write", func(t *testing.T) {
		nc := &scriptConn{r: strings.NewReader(""), okWrites: 1, writeErr: syscall.EPIPE}
		_, err := New(nc, stack).RoundTrip(context.Background(), req, nil)
		if !errors.Is(err, wire.ErrConnClosed) || !errors.Is(err, syscall.EPIPE) {
			t.Errorf("err = %v, want ErrConnClosed wrapping EPIPE", err)
		}
	})

	t.Run("broken head write", func(t *testing.T) {
		nc := &scriptConn{
			r:        strings.NewReader("HTTP/1.1 408 Request Timeout\r\n\r\n"),
			writeErr: syscall.ECONNRESET,
		}
		_, err := New(nc, stack).RoundTrip(context.Background(), req, nil)
		if !errors.Is(err, wire.ErrConnClosed) || !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("err = %v, want ErrConnClosed wrapping ECONNRESET", err)
		}
	})
}

func TestEmptyBodyReleasesWithoutARead(t *testing.T) {
	tests := []struct {
		name         string
		giveMethod   string
		giveResponse string
	}{
		{name: "204", giveMethod: "GET", giveResponse: "HTTP/1.1 204 No Content\r\n\r\n"},
		{
			name:         "content-length 0",
			giveMethod:   "GET",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		},
		{
			name:         "head",
			giveMethod:   "HEAD",
			giveResponse: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc := &scriptConn{r: strings.NewReader(tt.giveResponse)}
			released := false
			req := &wire.Request{Method: tt.giveMethod, Authority: "h", Path: "/"}
			resp, err := New(nc, wiredin.H1Stack{}).RoundTrip(context.Background(), req,
				func(*Conn) { released = true })
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			if err := resp.Body.Close(); err != nil || !released || nc.closed {
				t.Errorf("Close = %v, released %v, closed %v; want released, open", err,
					released, nc.closed)
			}
		})
	}
}

func TestBodyReadAfterClose(t *testing.T) {
	nc := &scriptConn{r: strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")}
	released := false
	req := &wire.Request{Method: "GET", Authority: "h", Path: "/"}
	resp, err := New(nc, wiredin.H1Stack{}).RoundTrip(context.Background(), req,
		func(*Conn) { released = true })
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := resp.Body.Read(make([]byte, 1)); !errors.Is(err, wire.ErrBodyClosed) {
		t.Errorf("Read after Close = %v, want ErrBodyClosed", err)
	}
	if released || !nc.closed {
		t.Errorf("released %v, closed %v; want closed", released, nc.closed)
	}
}

// serve runs fn on the server end of a pipe in a goroutine that the test waits for, and
// returns the client end and a channel closed when fn returns.
func serve(t *testing.T, fn func(net.Conn)) (net.Conn, <-chan struct{}) {
	t.Helper()
	t.Cleanup(func() { goleak.VerifyNone(t) })
	cli, srv := net.Pipe()
	// A hang fails the test instead of the run.
	if err := cli.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer srv.Close()
		fn(srv)
	}()
	t.Cleanup(func() {
		cli.Close()
		<-done
	})
	return cli, done
}

// expect reads want from nc and reports a mismatch.
func expect(t *testing.T, nc net.Conn, want string) {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(nc, got); err != nil || string(got) != want {
		t.Errorf("server read %q, %v; want %q", got, err, want)
	}
}

func waitFor(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

const _getHead = "GET / HTTP/1.1\r\nHost: h\r\n\r\n"

var _get = &wire.Request{Method: "GET", Authority: "h", Path: "/"}

func TestConnReuse(t *testing.T) {
	const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
	cli, _ := serve(t, func(srv net.Conn) {
		for range 2 {
			expect(t, srv, _getHead)
			if _, err := io.WriteString(srv, resp); err != nil {
				t.Errorf("write response: %v", err)
			}
		}
		_, _ = io.Copy(io.Discard, srv)
	})
	c := New(cli, wiredin.H1Stack{})
	for i := range 2 {
		var released *Conn
		r, err := c.RoundTrip(context.Background(), _get, func(c *Conn) { released = c })
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if got, err := io.ReadAll(r.Body); string(got) != "hi" || err != nil {
			t.Fatalf("request %d body = %q, %v", i, got, err)
		}
		if released != c || !c.Alive() {
			t.Fatalf("request %d: released %v, alive %v; want both", i, released == c, c.Alive())
		}
	}
}

func TestConnClosesWhenNotReusable(t *testing.T) {
	cli, done := serve(t, func(srv net.Conn) {
		expect(t, srv, _getHead)
		_, _ = io.WriteString(srv,
			"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi")
		// Returns once the client closes the connection.
		_, _ = io.Copy(io.Discard, srv)
	})
	released := false
	r, err := New(cli, wiredin.H1Stack{}).RoundTrip(context.Background(), _get,
		func(*Conn) { released = true })
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got, err := io.ReadAll(r.Body); string(got) != "hi" || err != nil {
		t.Fatalf("body = %q, %v", got, err)
	}
	waitFor(t, done, "the client to close the connection")
	if released {
		t.Error("released a connection the server asked to close")
	}
}

func TestConnAlive(t *testing.T) {
	closeNow := make(chan struct{})
	cli, done := serve(t, func(srv net.Conn) {
		expect(t, srv, _getHead)
		_, _ = io.WriteString(srv, "HTTP/1.1 204 No Content\r\n\r\n")
		<-closeNow
	})
	c := New(cli, wiredin.H1Stack{})
	if _, err := c.RoundTrip(context.Background(), _get, nil); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if !c.Alive() {
		t.Fatal("Alive() = false on an open connection")
	}
	close(closeNow)
	waitFor(t, done, "the server to close")
	if c.Alive() {
		t.Error("Alive() = true after the server closed")
	}
}

func TestConnNotAliveWithUnaskedBytes(t *testing.T) {
	cli, _ := serve(t, func(srv net.Conn) {
		_, _ = io.WriteString(srv, "HTTP/1.1 408 Request Timeout\r\n\r\n")
		_, _ = io.Copy(io.Discard, srv)
	})
	c := New(cli, wiredin.H1Stack{})
	// Alive is right to say true until the server's goroutine gets to write.
	for deadline := time.Now().Add(5 * time.Second); c.Alive(); {
		if time.Now().After(deadline) {
			t.Fatal("Alive() = true with an unasked response waiting")
		}
	}
}

func TestRoundTripCancelMidBody(t *testing.T) {
	cli, done := serve(t, func(srv net.Conn) {
		expect(t, srv, _getHead)
		_, _ = io.WriteString(srv, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
		_, _ = io.Copy(io.Discard, srv)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	released := false
	r, err := New(cli, wiredin.H1Stack{}).RoundTrip(ctx, _get, func(*Conn) { released = true })
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	got := make([]byte, 3)
	if _, err := io.ReadFull(r.Body, got); err != nil || string(got) != "abc" {
		t.Fatalf("read %q, %v", got, err)
	}
	start := time.Now()
	cancel()
	if _, err := r.Body.Read(got); !errors.Is(err, context.Canceled) {
		t.Errorf("Read after cancel = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Read returned %v after cancel, want at once", d)
	}
	waitFor(t, done, "the connection to close")
	if released {
		t.Error("released a cancelled connection")
	}
}

func TestRoundTripCancelBeforeHead(t *testing.T) {
	cli, done := serve(t, func(srv net.Conn) {
		expect(t, srv, _getHead)
		_, _ = io.Copy(io.Discard, srv)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := New(cli, wiredin.H1Stack{}).RoundTrip(ctx, _get, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("RoundTrip returned after %v, want soon after the 20ms deadline", d)
	}
	waitFor(t, done, "the connection to close")
}

func TestRoundTripServerClosesBeforeAnswer(t *testing.T) {
	cli, _ := serve(t, func(srv net.Conn) {
		expect(t, srv, _getHead)
	})
	_, err := New(cli, wiredin.H1Stack{}).RoundTrip(context.Background(), _get, nil)
	if !errors.Is(err, wire.ErrConnClosed) || !errors.Is(err, io.EOF) {
		t.Errorf("err = %v, want ErrConnClosed wrapping io.EOF", err)
	}
}

// TestRoundTripEarlyAnswerOverTCP has a loopback server answer before it reads the body
// and close, as servers that reject an upload do.
func TestRoundTripEarlyAnswerOverTCP(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv, err := ln.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer srv.Close()
		head := "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4194304\r\n\r\n"
		expect(t, srv, head)
		_, _ = io.WriteString(srv, "HTTP/1.1 413 Payload Too Large\r\n"+
			"Connection: close\r\nContent-Length: 0\r\n\r\n")
		// A lingering close: stop sending, then drain so the client sees a FIN, not a
		// reset that would discard the answer.
		_ = srv.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, srv)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})

	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	big := bytes.Repeat([]byte("a"), 4<<20)
	req := &wire.Request{
		Method: "POST", Authority: "h", Path: "/",
		Body: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(big)), nil
		},
		ContentLength: int64(len(big)),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := New(nc, wiredin.H1Stack{Headers: _dotnet.Headers}).RoundTrip(ctx, req, nil)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != 413 {
		t.Errorf("StatusCode = %d, want 413", resp.StatusCode)
	}
	_ = resp.Body.Close()
}
