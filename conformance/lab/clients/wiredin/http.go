package main

import (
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
		return browserRequest(name, raw)
	}
	header := []httpc.Field{{Name: "User-Agent", Value: fmt.Sprintf("lab/%s/%s", _labUA[name], tag)}}
	if u, ok := strings.CutPrefix(raw, "post:"); ok {
		header = append(header, httpc.Field{Name: "Content-Type", Value: "application/octet-stream"})
		return httpc.NewRequest("POST", u, header, _postBody)
	}
	return httpc.NewRequest("GET", raw, header, nil)
}

// browserRequest builds what the browser's page script asks for: the page's
// Referer, and on a POST its Origin and the script's content-type. They name
// the browser's own lab host, http-<name>.lab, so they compare equal with its.
func browserRequest(name, raw string) (*httpc.Request, error) {
	u, post := strings.CutPrefix(raw, "post:")
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	origin := fmt.Sprintf("https://http-%s.lab:%s", name, parsed.Port())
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
// and writes a JSON line per URL to out.
func fetchHTTP(c *httpc.Client, name, tag string, urls []string, out io.Writer) {
	for _, raw := range urls {
		line := map[string]any{"client": "wiredin", "profile": name, "test": tag, "url": raw}
		proto, status, err := fetchOne(c, name, tag, raw)
		line["ok"] = err == nil
		if err != nil {
			line["error"] = err.Error()
		} else {
			line["proto"], line["status"] = proto, status
		}
		b, _ := json.Marshal(line)
		fmt.Fprintln(out, string(b))
	}
}

func fetchOne(c *httpc.Client, name, tag, raw string) (string, int, error) {
	req, err := labRequest(name, tag, raw)
	if err != nil {
		return "", 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, err := c.Do(ctx, req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return "", 0, err
	}
	return protoName(resp.Proto), resp.StatusCode, nil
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
