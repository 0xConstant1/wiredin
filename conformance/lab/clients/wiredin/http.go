package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/0xConstant1/wiredin/httpc"
)

// _labUA is the client name in the User-Agent each reference lab client sends,
// lab/<name>/<tag>: the .NET 6 run builds the .NET 10 client's source, which
// writes lab/dotnet.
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
)

// _postBody is what every reference client POSTs for a post: URL.
var _postBody = make([]byte, 1024)

// _browsers are the profiles whose reference is a browser's fetch() from
// drive.py's page.
var _browsers = map[string]bool{"chrome": true, "firefox": true}

// labRequest builds the request the reference client of profile name sends for
// raw, with the caller headers it sets: User-Agent, and Content-Type on a POST.
// Everything else on the wire is the profile's HTTP stack.
func labRequest(name, tag, raw string) (*httpc.Request, error) {
	if _browsers[name] {
		return browserRequest(raw)
	}
	if strings.HasSuffix(name, _navSuffix) {
		return httpc.NewRequest("GET", raw, nil, nil)
	}
	header := []httpc.Field{{Name: "User-Agent", Value: fmt.Sprintf("lab/%s/%s", _labUA[name], tag)}}
	u, late := strings.CutPrefix(raw, "late:")
	u, post := strings.CutPrefix(u, "post:")
	if late || post {
		header = append(header, httpc.Field{Name: "Content-Type", Value: "application/octet-stream"})
		req, err := httpc.NewRequest("POST", u, header, _postBody)
		if err == nil && late {
			req.Body = func() (io.ReadCloser, error) {
				return io.NopCloser(&lateReader{r: bytes.NewReader(_postBody)}), nil
			}
		}
		return req, err
	}
	return httpc.NewRequest("GET", raw, header, nil)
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

// browserRequest builds what the browser's page script asks for: the page's
// Referer, and on a POST its Origin and the script's content-type. They name
// the browser's own lab host, http-<name>.lab for http-wiredin-<name>.lab, so
// they compare equal with its.
func browserRequest(raw string) (*httpc.Request, error) {
	u, post := strings.CutPrefix(raw, "post:")
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	origin := "https://" + strings.Replace(parsed.Host, "http-wiredin-", "http-", 1)
	header := []httpc.Field{{Name: "Referer", Value: origin + "/lab/page"}}
	if !post {
		return httpc.NewRequest("GET", u, header, nil)
	}
	header = append(header,
		httpc.Field{Name: "Origin", Value: origin},
		httpc.Field{Name: "content-type", Value: "application/octet-stream"})
	return httpc.NewRequest("POST", u, header, _postBody)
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
	for _, raw := range urls {
		if strings.HasSuffix(name, _navSuffix) && strings.HasPrefix(raw, "post:") {
			continue
		}
		u, hold := strings.CutPrefix(raw, "hold:")
		ctx, cancel := context.WithTimeout(context.Background(), _timeout)
		resp, err := send(ctx, c, name, tag, u)
		if err == nil && hold {
			holds = append(holds, held{raw: raw, resp: resp, cancel: cancel})
			continue
		}
		if err == nil {
			err = drain(resp)
		}
		cancel()
		report(raw, resp, err)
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

func send(ctx context.Context, c *httpc.Client, name, tag, raw string) (*httpc.Response, error) {
	req, err := labRequest(name, tag, raw)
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
