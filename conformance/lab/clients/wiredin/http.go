package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/0xConstant1/wiredin/httpc"
)

// _labUA is the client name in the User-Agent each reference lab client sends,
// lab/<name>/<tag>: the .NET 6 run builds the .NET 10 client's source, which
// writes lab/dotnet. The Android app leaves OkHttp's own.
var _labUA = map[string]string{
	"dotnet":  "dotnet",
	"dotnet6": "dotnet",
	"okhttp":  "okhttp",
	"python":  "python",
	"openssl": "openssl",
	"curl":    "curl",
}

const (
	_lateBody = 500 * time.Millisecond
	// _holdTime is how long drive.py's page leaves hold: bodies unread.
	_holdTime = 3 * time.Second
	_timeout  = 20 * time.Second
	// _slowTimeout is for h1-slow, whose response takes minutes.
	_slowTimeout       = 300 * time.Second
	_okHTTPReadTimeout = 10 * time.Second
	// _clickWait is how long drive.py rests after it clicks a link or a form's button.
	_clickWait = 2 * time.Second
)

// _postBody is what every reference client POSTs for a post: URL, and _curlExpectBody what
// curl does for an expect: one, enough for it to ask with Expect: 100-continue.
var (
	_postBody       = make([]byte, 1024)
	_curlExpectBody = make([]byte, 2<<20)
)

// The cookies the reference clients send for cookie: and cookies: URLs.
const (
	_shortCookie = "a=1"
	_bothCookies = "a=1; session=0123456789abcdefghijklmnop"
)

// _dotnetHeaders are what the .NET client's headers: URLs add (Spelling.Lab), as its app
// gives them.
var _dotnetHeaders = []httpc.Field{
	{Name: "accept", Value: "text/html;q=0.90 ,application/json;charset=utf-8,*/*;Q=0.5"},
	{Name: "accept-language", Value: "en-US,en;q=0.50"},
	{Name: "CACHE-CONTROL", Value: "max-age=0,no-cache"},
	{Name: "if-none-match", Value: `"a",W/"b"`},
	{Name: "referer", Value: "https://example.com"},
	{Name: "x-request-id", Value: "7 ,8"},
	{Name: "x-twice", Value: "1"},
	{Name: "cookie", Value: "a=1"},
	{Name: "X-Twice", Value: "2"},
	{Name: "Cookie", Value: "b=2"},
}

// _browsers are the profiles whose reference is a browser's fetch() from
// drive.py's page, or a device's from httpprobe's.
var _browsers = map[string]bool{
	"chrome": true, "firefox": true, "edge": true, "chrome-android": true, "safari": true,
}

// script sends a run's words as the reference client of profile name does. A
// word is a URL, with prefixes that say how to ask for it, or a step of its own.
type script struct {
	name, tag string
	cookie    string // what a cookie:NAME=VALUE;... word gave the browser's page
	page      string // the page a navigation run is on, for its next Referer
}

// step does what a word that sends no request asks for, and reports whether it was one.
func (s *script) step(word string) bool {
	if n, ok := strings.CutPrefix(word, "wait:"); ok {
		seconds, _ := strconv.Atoi(n)
		time.Sleep(time.Duration(seconds) * time.Second)
		return true
	}
	if jar, ok := strings.CutPrefix(word, "cookie:"); ok && !strings.Contains(word, "https://") {
		s.cookie = strings.ReplaceAll(jar, ";", "; ")
		return true
	}
	return false
}

// request builds the request the reference client sends for word, with the
// caller headers it sets. Everything else on the wire is the profile's HTTP
// stack.
func (s *script) request(word string) (*httpc.Request, error) {
	switch {
	case _browsers[s.name]:
		return s.fetch(word)
	case strings.HasSuffix(s.name, _navSuffix):
		return s.navigate(word)
	}
	var header []httpc.Field
	if ua, ok := _labUA[s.name]; ok {
		header = append(header, httpc.Field{Name: "User-Agent", Value: fmt.Sprintf("lab/%s/%s", ua, s.tag)})
	}
	curl := s.name == "curl"
	how, raw := cutWord(word)
	var body []byte
	switch how {
	case "":
	case "cookie":
		value := _bothCookies
		if curl {
			value = _shortCookie
		}
		header = append(header, httpc.Field{Name: "Cookie", Value: value})
	case "cookies":
		header = append(header, httpc.Field{Name: "Cookie", Value: _bothCookies})
	case "field":
		header = append(header, httpc.Field{Name: "X-Big", Value: strings.Repeat("x", 3100)})
	case "headers":
		header = append(header, _dotnetHeaders...)
	case "expect":
		if body = _curlExpectBody; !curl {
			body = _postBody
			header = append(header, httpc.Field{Name: "Expect", Value: "100-continue"})
		}
	case "post", "late":
		body = _postBody
	default:
		return nil, fmt.Errorf("unknown word %q", word)
	}
	if curl && how == "late" { // -T from a pipe: no type and no length
		req, err := httpc.NewRequest("POST", raw, header, nil)
		if err == nil {
			req.ContentLength = -1
			req.Body = func() (io.ReadCloser, error) { return io.NopCloser(&pipeReader{}), nil }
		}
		return req, err
	}
	if body == nil {
		return httpc.NewRequest("GET", raw, header, nil)
	}
	header = append(header, httpc.Field{Name: "Content-Type", Value: "application/octet-stream"})
	req, err := httpc.NewRequest("POST", raw, header, body)
	if err == nil && how == "late" {
		req.Body = func() (io.ReadCloser, error) {
			return io.NopCloser(&lateReader{r: bytes.NewReader(body)}), nil
		}
	}
	return req, err
}

// cutWord splits a word into its prefix, "" for none, and its URL.
func cutWord(word string) (how, raw string) {
	i := strings.Index(word, "https://")
	if i <= 0 {
		return "", word
	}
	return word[:i-1], word[i:]
}

// lateReader gives its first octet _lateBody after it is asked for one, as
// the reference clients' late: bodies do.
type lateReader struct {
	r     io.Reader
	begun bool
}

func (l *lateReader) Read(p []byte) (int, error) {
	if !l.begun {
		l.begun = true
		time.Sleep(_lateBody)
	}
	return l.r.Read(p)
}

// pipeReader is what run.sh writes into the pipe curl uploads from: 1 KiB
// after a second and 1 KiB half a second later.
type pipeReader struct{ reads int }

func (r *pipeReader) Read(p []byte) (int, error) {
	r.reads++
	switch r.reads {
	case 1:
		time.Sleep(time.Second)
	case 2:
		time.Sleep(500 * time.Millisecond)
	default:
		return 0, io.EOF
	}
	return copy(p, _postBody), nil
}

// fetch builds what the browser's page script asks for: the page's
// Referer, and on a POST its Origin and the script's content-type.
func (s *script) fetch(word string) (*httpc.Request, error) {
	how, raw := cutWord(word)
	origin, err := labOrigin(raw)
	if err != nil {
		return nil, err
	}
	header := []httpc.Field{{Name: "Referer", Value: origin + "/lab/page"}}
	if s.cookie != "" {
		header = append(header, httpc.Field{Name: "Cookie", Value: s.cookie})
	}
	var body []byte
	size, sized := strings.CutPrefix(how, "len")
	switch {
	case how == "":
		return httpc.NewRequest("GET", raw, header, nil)
	case how == "post":
		body = _postBody
	case sized:
		n, err := strconv.Atoi(size)
		if err != nil {
			return nil, err
		}
		body = make([]byte, n)
	default:
		return nil, fmt.Errorf("unknown word %q", word)
	}
	header = append(header,
		httpc.Field{Name: "Origin", Value: origin},
		httpc.Field{Name: "content-type", Value: "application/octet-stream"})
	return httpc.NewRequest("POST", raw, header, body)
}

// navigate builds what the browser sends for a URL from its address bar, for
// a click on a link (link:) and for a form's POST (form:). A device's walk
// begins at a page behind a certificate warning (warned:), and comes to its
// HTTP/1 half by a link from the other port (hop:).
func (s *script) navigate(word string) (*httpc.Request, error) {
	how, raw := cutWord(word)
	origin, err := labOrigin(raw)
	if err != nil {
		return nil, err
	}
	var header []httpc.Field
	if s.cookie != "" {
		header = append(header, httpc.Field{Name: "Cookie", Value: s.cookie})
	}
	from := s.page
	u, _ := url.Parse(raw) // labOrigin parsed it
	s.page = origin + u.RequestURI()
	chromium := !strings.HasPrefix(s.name, "firefox") && !strings.HasPrefix(s.name, "safari")
	switch {
	case how == "":
		return httpc.NewRequest("GET", raw, header, nil)
	case how == "warned" && chromium:
		header = append(header, httpc.Field{Name: "Cache-Control", Value: "max-age=0"})
		return httpc.NewRequest("GET", raw, header, nil)
	case how == "hop" && chromium:
		header = append(header,
			httpc.Field{Name: "Referer", Value: origin + "/"},
			httpc.Field{Name: "Sec-Fetch-Site", Value: "same-site"})
		return httpc.NewRequest("GET", raw, header, nil)
	case how == "warned", how == "hop": // Safari warned at each port
		header = append(header,
			httpc.Field{Name: "Referer", Value: ""},
			httpc.Field{Name: "Sec-Fetch-Site", Value: "cross-site"})
		return httpc.NewRequest("GET", raw, header, nil)
	}
	header = append(header,
		httpc.Field{Name: "Referer", Value: from},
		httpc.Field{Name: "Sec-Fetch-Site", Value: "same-origin"})
	switch how {
	case "link":
		return httpc.NewRequest("GET", raw, header, nil)
	case "form":
		header = append(header,
			httpc.Field{Name: "Origin", Value: origin},
			httpc.Field{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
		if chromium {
			header = append(header, httpc.Field{Name: "Cache-Control", Value: "max-age=0"})
		}
		return httpc.NewRequest("POST", raw, header, []byte("q=lab"))
	}
	return nil, fmt.Errorf("unknown word %q", word)
}

// labOrigin returns raw's origin at the browser's own lab host, http-<name>.lab
// for http-wiredin-<name>.lab, so that what names it compares equal.
func labOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return "https://" + strings.Replace(u.Host, "http-wiredin-", "http-", 1), nil
}

// fetchHTTP sends each URL in turn on c, as the reference client's run does,
// and writes a JSON line per URL to out. The bodies of hold: URLs are read at
// the end, _holdTime later. A navigation run leaves the POSTs out.
func fetchHTTP(c *httpc.Client, name, tag string, urls []string, out io.Writer) {
	report := func(raw string, resp *httpc.Response, err error) {
		line := map[string]any{"client": "wiredin", "profile": name, "test": tag, "url": raw, "ok": err == nil}
		if err != nil {
			line["error"] = err.Error()
		} else {
			line["proto"], line["status"] = protoName(resp.Proto), resp.StatusCode
		}
		b, _ := json.Marshal(line)
		fmt.Fprintln(out, string(b))
	}
	type held struct {
		raw    string
		resp   *httpc.Response
		cancel context.CancelFunc
	}
	var holds []held
	s := script{name: name, tag: tag}
	for _, raw := range urls {
		if s.step(raw) {
			continue
		}
		if strings.HasSuffix(name, _navSuffix) && strings.HasPrefix(raw, "post:") {
			continue
		}
		u, hold := strings.CutPrefix(raw, "hold:")
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout(u))
		resp, err := s.send(ctx, c, u)
		if err == nil && hold {
			holds = append(holds, held{raw: raw, resp: resp, cancel: cancel})
			continue
		}
		if err == nil {
			err = drain(resp)
		}
		cancel()
		report(raw, resp, err)
		if strings.HasPrefix(raw, "link:") || strings.HasPrefix(raw, "form:") {
			time.Sleep(_clickWait)
		}
	}
	if len(holds) > 0 {
		time.Sleep(_holdTime)
	}
	for _, h := range holds {
		err := drain(h.resp)
		h.cancel()
		report(h.raw, h.resp, err)
	}
}

// timeout is how long the reference client gives word: OkHttp's read timeout
// ends its wait for a 100 (Continue).
func (s *script) timeout(word string) time.Duration {
	switch {
	case s.tag == "h1-slow":
		return _slowTimeout
	case strings.HasSuffix(s.name, "okhttp") && strings.HasPrefix(word, "expect:"):
		return _okHTTPReadTimeout
	}
	return _timeout
}

func (s *script) send(ctx context.Context, c *httpc.Client, word string) (*httpc.Response, error) {
	req, err := s.request(word)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, req)
}

func drain(resp *httpc.Response) error {
	defer resp.Body.Close()
	_, err := io.Copy(io.Discard, resp.Body)
	return err
}

func protoName(p httpc.Proto) string {
	switch p {
	case httpc.ProtoHTTP10:
		return "HTTP/1.0"
	case httpc.ProtoHTTP11:
		return "HTTP/1.1"
	case httpc.ProtoH2:
		return "HTTP/2.0"
	}
	return "unknown"
}
