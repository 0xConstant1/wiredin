package layout

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin"
)

// fields builds header fields from name, value pairs.
func fields(kv ...string) []wiredin.HeaderField {
	out := make([]wiredin.HeaderField, 0, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		out = append(out, wiredin.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

var (
	_slot = wiredin.TemplateField{Kind: wiredin.FieldCaller}
	_host = wiredin.TemplateField{Name: "Host", Kind: wiredin.FieldComputed}
	_cl   = wiredin.TemplateField{Name: "Content-Length", Kind: wiredin.FieldComputed}
	_te   = wiredin.TemplateField{Name: "Transfer-Encoding", Kind: wiredin.FieldComputed}

	_pinnedHost = wiredin.TemplateField{Name: "Host", Kind: wiredin.FieldComputed, Pin: true}
	_dotnet     = wiredin.HeaderTemplate{_pinnedHost, _slot, _cl, _te}
	_urllib     = wiredin.HeaderTemplate{
		{Name: "Accept-Encoding", Value: "identity", Kind: wiredin.FieldDefault},
		_host,
		_slot,
		{Name: "Connection", Value: "close", Kind: wiredin.FieldDefault},
	}
)

func TestMerge(t *testing.T) {
	tests := []struct {
		name         string
		giveTemplate wiredin.HeaderTemplate
		giveCaller   []wiredin.HeaderField
		giveComputed []wiredin.HeaderField
		want         []wiredin.HeaderField
	}{
		{
			name:         "empty template puts host first",
			giveCaller:   fields("User-Agent", "x", "accept", "*/*"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "User-Agent", "x", "accept", "*/*"),
		},
		{
			name:         "empty template puts content-length last",
			giveCaller:   fields("User-Agent", "x"),
			giveComputed: fields("Host", "h", "Content-Length", "5"),
			want:         fields("Host", "h", "User-Agent", "x", "Content-Length", "5"),
		},
		{
			name:         "empty template keeps the caller's host at its place",
			giveCaller:   fields("User-Agent", "x", "host", "c"),
			giveComputed: fields("Host", "h"),
			want:         fields("User-Agent", "x", "host", "c"),
		},
		{
			name:         "empty template with nothing",
			giveComputed: nil,
			want:         nil,
		},
		{
			name:         "dotnet get",
			giveTemplate: _dotnet,
			giveCaller:   fields("User-Agent", "Radarr/6.0", "Accept", "*/*"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "User-Agent", "Radarr/6.0", "Accept", "*/*"),
		},
		{
			name:         "dotnet post",
			giveTemplate: _dotnet,
			giveCaller:   fields("Content-Type", "text/plain"),
			giveComputed: fields("Host", "h", "Content-Length", "5"),
			want:         fields("Host", "h", "Content-Type", "text/plain", "Content-Length", "5"),
		},
		{
			name:         "dotnet chunked",
			giveTemplate: _dotnet,
			giveComputed: fields("Host", "h", "Transfer-Encoding", "chunked"),
			want:         fields("Host", "h", "Transfer-Encoding", "chunked"),
		},
		{
			name:         "computed takes the template's case",
			giveTemplate: wiredin.HeaderTemplate{{Name: "host", Kind: wiredin.FieldComputed}},
			giveComputed: fields("Host", "h"),
			want:         fields("host", "h"),
		},
		{
			name:         "pinned host puts the caller's at the template's place in its case",
			giveTemplate: _dotnet,
			giveCaller:   fields("Accept", "*/*", "HOST", "c"),
			giveComputed: fields("Host", "h"),
			want:         fields("HOST", "c", "Accept", "*/*"),
		},
		{
			name:         "unpinned host leaves the caller's in the caller's order",
			giveTemplate: wiredin.HeaderTemplate{_host, _slot},
			giveCaller:   fields("Accept", "*/*", "HOST", "c"),
			giveComputed: fields("Host", "h"),
			want:         fields("Accept", "*/*", "HOST", "c"),
		},
		{
			name: "pinned content-length puts the caller's at the template's place",
			giveTemplate: wiredin.HeaderTemplate{
				_host,
				_slot,
				{Name: "Content-Length", Kind: wiredin.FieldComputed, Pin: true},
			},
			giveCaller:   fields("content-length", "5", "Accept", "*/*"),
			giveComputed: fields("Host", "h", "Content-Length", "5"),
			want:         fields("Host", "h", "Accept", "*/*", "content-length", "5"),
		},
		{
			name:         "unpinned content-length leaves the caller's in the caller's order",
			giveTemplate: _dotnet,
			giveCaller:   fields("content-length", "5", "Accept", "*/*"),
			giveComputed: fields("Host", "h", "Content-Length", "5"),
			want:         fields("Host", "h", "content-length", "5", "Accept", "*/*"),
		},
		{
			name:         "urllib get",
			giveTemplate: _urllib,
			giveCaller:   fields("User-Agent", "Python-urllib/3.14"),
			giveComputed: fields("Host", "h"),
			want: fields("Accept-Encoding", "identity", "Host", "h",
				"User-Agent", "Python-urllib/3.14", "Connection", "close"),
		},
		{
			name:         "unpinned defaults leave the caller's in the caller's order",
			giveTemplate: _urllib,
			giveCaller:   fields("Connection", "keep-alive", "User-Agent", "u", "accept-encoding", "gzip"),
			giveComputed: fields("Host", "h"),
			want: fields("Host", "h",
				"Connection", "keep-alive", "User-Agent", "u", "accept-encoding", "gzip"),
		},
		{
			name: "pinned default puts the caller's at the template's place",
			giveTemplate: wiredin.HeaderTemplate{
				{Name: "Accept-Encoding", Value: "identity", Kind: wiredin.FieldDefault, Pin: true},
				_host,
				_slot,
			},
			giveCaller:   fields("User-Agent", "u", "accept-encoding", "gzip"),
			giveComputed: fields("Host", "h"),
			want:         fields("accept-encoding", "gzip", "Host", "h", "User-Agent", "u"),
		},
		{
			name: "unpinned default with no caller slot leaves the caller's last",
			giveTemplate: wiredin.HeaderTemplate{
				_host,
				{Name: "Accept", Value: "*/*", Kind: wiredin.FieldDefault},
				{Name: "Connection", Value: "close", Kind: wiredin.FieldDefault},
			},
			giveCaller:   fields("B", "2", "accept", "text/html"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "Connection", "close", "B", "2", "accept", "text/html"),
		},
		{
			name:         "urllib post puts the unplaced content-length last",
			giveTemplate: _urllib,
			giveComputed: fields("Host", "h", "Content-Length", "3"),
			want: fields("Accept-Encoding", "identity", "Host", "h",
				"Connection", "close", "Content-Length", "3"),
		},
		{
			name: "template without host puts host first",
			giveTemplate: wiredin.HeaderTemplate{
				{Name: "Accept", Value: "*/*", Kind: wiredin.FieldDefault},
				_slot,
			},
			giveCaller:   fields("User-Agent", "u"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "Accept", "*/*", "User-Agent", "u"),
		},
		{
			name:         "no caller slot puts the caller's fields last",
			giveTemplate: wiredin.HeaderTemplate{_host, _cl},
			giveCaller:   fields("B", "2", "A", "1"),
			giveComputed: fields("Host", "h", "Content-Length", "0"),
			want:         fields("Host", "h", "Content-Length", "0", "B", "2", "A", "1"),
		},
		{
			name: "named caller field places the caller's header there",
			giveTemplate: wiredin.HeaderTemplate{
				_host,
				{Name: "User-Agent", Kind: wiredin.FieldCaller},
				_slot,
				{Name: "Cookie", Kind: wiredin.FieldCaller},
			},
			giveCaller:   fields("Cookie", "a=1", "Accept", "*/*", "user-agent", "u"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "user-agent", "u", "Accept", "*/*", "Cookie", "a=1"),
		},
		{
			name: "named caller field the caller did not send writes nothing",
			giveTemplate: wiredin.HeaderTemplate{
				{Name: "User-Agent", Kind: wiredin.FieldCaller},
				_host,
				_slot,
			},
			giveCaller:   fields("Accept", "*/*"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "Accept", "*/*"),
		},
		{
			name:         "repeated caller fields stay together at the template's place",
			giveTemplate: wiredin.HeaderTemplate{_host, {Name: "Cookie", Kind: wiredin.FieldCaller}, _slot},
			giveCaller:   fields("Cookie", "a=1", "Accept", "*/*", "cookie", "b=2"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "Cookie", "a=1", "cookie", "b=2", "Accept", "*/*"),
		},
		{
			name:         "repeated caller fields in the slot keep their order",
			giveTemplate: _dotnet,
			giveCaller:   fields("X", "1", "Y", "2", "X", "3"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "X", "1", "Y", "2", "X", "3"),
		},
		{
			name:         "computed the template names but the request lacks is skipped",
			giveTemplate: _dotnet,
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h"),
		},
		{
			name: "default named host is the template's rule, not the computed one",
			giveTemplate: wiredin.HeaderTemplate{
				_slot,
				{Name: "Host", Value: "fixed", Kind: wiredin.FieldDefault},
			},
			giveCaller:   fields("A", "1"),
			giveComputed: fields("Host", "h"),
			want:         fields("A", "1", "Host", "fixed"),
		},
		{
			name:         "more caller fields than the stack bitmap",
			giveTemplate: wiredin.HeaderTemplate{_host, {Name: "Z", Kind: wiredin.FieldCaller}, _slot},
			giveCaller:   append(numbered(39), fields("Z", "z")...),
			giveComputed: fields("Host", "h"),
			want:         slices.Concat(fields("Host", "h", "Z", "z"), numbered(39)),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Merge(nil, tt.giveTemplate, tt.giveCaller, tt.giveComputed)
			if !slices.Equal(got, tt.want) {
				t.Errorf("Merge() =\n%v\nwant\n%v", got, tt.want)
			}
		})
	}
}

// numbered returns n fields named F0, F1, ...
func numbered(n int) []wiredin.HeaderField {
	out := make([]wiredin.HeaderField, 0, n)
	for i := range n {
		out = append(out, wiredin.HeaderField{Name: "F" + strconv.Itoa(i), Value: "v"})
	}
	return out
}

// TestMergeCallerValue checks the presets whose library rewrites a caller's value:
// urllib's Connection: close, .NET's AutomaticDecompression and OkHttp's framing fields.
func TestMergeCallerValue(t *testing.T) {
	template := func(preset string, h2 bool) wiredin.HeaderTemplate {
		p, err := wiredin.Preset(preset)
		if err != nil {
			t.Fatal(err)
		}
		if h2 {
			return p.HTTP.H2.Headers
		}
		return p.HTTP.H1.Headers
	}
	urllib := template("python-urllib-3.14", false)
	dotnet := template("dotnet-10", false)
	dotnetH2 := template("dotnet-10", true)
	okhttp := template("okhttp-jvm-25", false)
	okhttpH2 := template("okhttp-jvm-25", true)
	tests := []struct {
		name         string
		giveTemplate wiredin.HeaderTemplate
		giveCaller   []wiredin.HeaderField
		giveComputed []wiredin.HeaderField
		want         []wiredin.HeaderField
	}{
		{
			name:         "urllib closes over the caller's Connection, at the caller's place",
			giveTemplate: urllib,
			giveCaller:   fields("Connection", "Keep-Alive", "X-A", "1"),
			giveComputed: fields("Host", "h"),
			want: fields("Accept-Encoding", "identity", "Host", "h",
				"User-Agent", "Python-urllib/3.14", "Connection", "close", "X-A", "1"),
		},
		{
			name:         "urllib's own Connection goes last when the caller sent none",
			giveTemplate: urllib,
			giveCaller:   fields("X-A", "1"),
			giveComputed: fields("Host", "h"),
			want: fields("Accept-Encoding", "identity", "Host", "h",
				"User-Agent", "Python-urllib/3.14", "X-A", "1", "Connection", "close"),
		},
		{
			name:         ".NET appends the encodings the caller's Accept-Encoding lacks",
			giveTemplate: dotnet,
			giveCaller:   fields("accept-encoding", "deflate", "X-A", "1"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "accept-encoding", "deflate, gzip, br", "X-A", "1"),
		},
		{
			name:         ".NET compares tokens, case and quality aside",
			giveTemplate: dotnet,
			giveCaller:   fields("Accept-Encoding", "GZIP;q=0.5"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "Accept-Encoding", "GZIP; q=0.5, br"),
		},
		{
			name:         ".NET merges the caller's Accept-Encoding fields into the first",
			giveTemplate: dotnet,
			giveCaller:   fields("Accept-Encoding", "br", "X-A", "1", "Accept-Encoding", "zstd"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "Accept-Encoding", "br, zstd, gzip", "X-A", "1"),
		},
		{
			name:         ".NET writes its own when the caller sent none",
			giveTemplate: dotnet,
			giveCaller:   fields("X-A", "1"),
			giveComputed: fields("Host", "h"),
			want:         fields("Host", "h", "X-A", "1", "Accept-Encoding", "gzip, br"),
		},
		{
			name:         ".NET over h2 appends the same",
			giveTemplate: dotnetH2,
			giveCaller:   fields("accept-encoding", "identity"),
			want:         fields("accept-encoding", "identity, gzip, br"),
		},
		{
			name:         "OkHttp writes its own Content-Length over the caller's, at its place",
			giveTemplate: okhttp,
			giveCaller:   fields("content-length", "0005", "X-A", "1"),
			giveComputed: fields("Host", "h", "Content-Length", "5"),
			want: fields("X-A", "1", "Content-Length", "5", "Host", "h",
				"Connection", "Keep-Alive", "Accept-Encoding", "gzip",
				"User-Agent", "okhttp/4.11.0"),
		},
		{
			name:         "OkHttp writes its own Transfer-Encoding over the caller's",
			giveTemplate: okhttp,
			giveCaller:   fields("transfer-encoding", "CHUNKED"),
			giveComputed: fields("Host", "h", "Transfer-Encoding", "chunked"),
			want: fields("Transfer-Encoding", "chunked", "Host", "h",
				"Connection", "Keep-Alive", "Accept-Encoding", "gzip",
				"User-Agent", "okhttp/4.11.0"),
		},
		{
			name:         "OkHttp keeps the caller's Content-Length when the request computes none",
			giveTemplate: okhttp,
			giveCaller:   fields("content-length", "0"),
			giveComputed: fields("Host", "h"),
			want: fields("content-length", "0", "Host", "h",
				"Connection", "Keep-Alive", "Accept-Encoding", "gzip",
				"User-Agent", "okhttp/4.11.0"),
		},
		{
			name:         "OkHttp over h2 writes its own content-length",
			giveTemplate: okhttpH2,
			giveCaller:   fields("Content-Length", "05"),
			giveComputed: fields("content-length", "5"),
			want: fields("content-length", "5", "accept-encoding", "gzip",
				"user-agent", "okhttp/4.11.0"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Merge(nil, tt.giveTemplate, tt.giveCaller, tt.giveComputed)
			if !slices.Equal(got, tt.want) {
				t.Errorf("Merge() =\n  %v\nwant\n  %v", got, tt.want)
			}
		})
	}
}

// TestMergeSafariOrder holds the orders Safari 27.2 sent its headers in, which move with their
// number: a navigation, a fetch(), a POST, and both with headers of the script's.
func TestMergeSafariOrder(t *testing.T) {
	stack, ok := wiredin.HTTPStackByName("safari")
	if !ok {
		t.Fatal("no safari stack")
	}
	script := fields("Referer", "r", "x-lab-b", "1", "X-Lab-A", "2", "Accept", "application/json",
		"Authorization", "a", "Cache-Control", "no-cache", "If-None-Match", "e", "Pragma", "p")
	last := []string{"Accept-Language", "Priority", "Accept-Encoding", "Connection"}
	tests := []struct {
		name   string
		body   bool
		caller []wiredin.HeaderField
		want   []string
	}{
		{
			name: "typed address",
			want: []string{
				"Sec-Fetch-Dest", "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode",
			},
		},
		{
			name:   "get",
			caller: fields("Referer", "r"),
			want: []string{
				"Sec-Fetch-Dest", "User-Agent", "Accept", "Referer", "Sec-Fetch-Site",
				"Sec-Fetch-Mode",
			},
		},
		{
			name:   "post",
			body:   true,
			caller: fields("Referer", "r", "Origin", "o", "Content-Type", "c"),
			want: []string{
				"Accept", "Content-Type", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode",
				"User-Agent", "Referer", "Sec-Fetch-Dest", "Content-Length",
			},
		},
		{
			name:   "get with a script's",
			caller: script,
			want: []string{
				"Pragma", "Authorization", "x-lab-b", "Accept", "Sec-Fetch-Site", "If-None-Match",
				"Cache-Control", "X-Lab-A", "Sec-Fetch-Mode", "Referer", "User-Agent",
				"Sec-Fetch-Dest",
			},
		},
		{
			name:   "post with a script's",
			body:   true,
			caller: slices.Concat(script, fields("Origin", "o", "Content-Type", "c")),
			want: []string{
				"Content-Type", "Pragma", "Authorization", "x-lab-b", "Accept", "Sec-Fetch-Site",
				"If-None-Match", "Cache-Control", "X-Lab-A", "Sec-Fetch-Mode", "Origin",
				"User-Agent", "Referer", "Content-Length", "Sec-Fetch-Dest",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			template, computed := stack.H1.Headers, fields("Host", "h")
			if tt.body {
				template = stack.H1.BodyHeaders
				computed = fields("Host", "h", "Content-Length", "2")
			}
			var got []string
			for _, f := range Merge(nil, template, tt.caller, computed) {
				got = append(got, f.Name)
			}
			if want := slices.Concat([]string{"Host"}, tt.want, last); !slices.Equal(got, want) {
				t.Errorf("order\n  %v\nwant\n  %v", got, want)
			}
		})
	}
}

// TestHashOrder checks what no capture holds: repeats stay together, in order, and every field
// survives at any number of them.
func TestHashOrder(t *testing.T) {
	run := fields("x-a", "1", "Accept", "2", "X-A", "3")
	hashOrder(run)
	i := slices.IndexFunc(run, func(f wiredin.HeaderField) bool { return f.Value == "1" })
	if i > 1 || run[i+1].Value != "3" {
		t.Errorf("order %v, want x-a's fields together", run)
	}
	for _, n := range []int{0, 1, 32, 33, 390, 391} {
		var run []wiredin.HeaderField
		for i := range n {
			run = append(run, wiredin.HeaderField{Name: "x-" + strconv.Itoa(i)})
		}
		hashOrder(run)
		if got := distinct(run); got != n {
			t.Errorf("%d fields left of %d", got, n)
		}
	}
}

// TestMergeRespellsCallerValue holds what .NET 9 wrote for a caller's Accept-Encoding with
// AutomaticDecompression set to GZip and Brotli.
func TestMergeRespellsCallerValue(t *testing.T) {
	template := wiredin.HeaderTemplate{
		_slot,
		{Name: "accept-encoding", Value: "gzip, br", Kind: wiredin.FieldDefault,
			OnCaller: wiredin.CallerAppend},
	}
	tests := []struct{ give, want string }{
		{give: "gzip;q=0.5", want: "gzip; q=0.5, br"},
		{give: "gzip;q=0.5, , deflate;q=1", want: "gzip; q=0.5, deflate; q=1.0, br"},
		{give: "gzip ; Q = 0.123", want: "gzip; q=0.123, br"},
		{give: "gzip,br", want: "gzip, br"},
		{give: "*;q=0", want: "*; q=0.0, gzip, br"},
		{give: "gzip;q=0.12355,br;q=1.", want: "gzip; q=0.124, br; q=1.0"},
		{give: "gzip;q=0.1234", want: "gzip; q=0.123, br"},
		{give: "gzip;q=0.1235", want: "gzip; q=0.124, br"},
		{give: "gzip;q=0.0005", want: "gzip; q=0.001, br"},
		{give: "gzip;q=0.0004", want: "gzip; q=0.0, br"},
		{give: "gzip;q=0.0625", want: "gzip; q=0.063, br"},
		{give: "gzip;q=0.9995", want: "gzip; q=1.0, br"},
		{give: "gzip;q=0.99949", want: "gzip; q=0.999, br"},
		// Values it cannot read stay as they are and list nothing.
		{give: "gzip;q=0.5;x=1", want: "gzip;q=0.5;x=1, gzip, br"},
		{give: "identity, gzip;q=2", want: "identity, gzip;q=2, gzip, br"},
		{give: "gzip;q=.5", want: "gzip;q=.5, gzip, br"},
		{give: "", want: ", gzip, br"},
	}
	for _, tt := range tests {
		t.Run(tt.give, func(t *testing.T) {
			got := Merge(nil, template, fields("accept-encoding", tt.give), nil)
			if want := fields("accept-encoding", tt.want); !slices.Equal(got, want) {
				t.Errorf("Merge() = %q, want %q", got, want)
			}
		})
	}
}

func TestMergeAppendsToDst(t *testing.T) {
	dst := fields("Keep", "me")
	got := Merge(dst, _dotnet, fields("A", "1"), fields("Host", "h"))
	want := fields("Keep", "me", "Host", "h", "A", "1")
	if !slices.Equal(got, want) {
		t.Errorf("Merge() = %v, want %v", got, want)
	}
}

func TestMergeH2(t *testing.T) {
	chrome := wiredin.HeaderTemplate{
		_slot,
		{Name: "priority", Value: "u=0, i", Kind: wiredin.FieldDefault},
	}
	tests := []struct {
		name         string
		giveTemplate wiredin.HeaderTemplate
		giveCaller   []wiredin.HeaderField
		giveComputed []wiredin.HeaderField
		want         []wiredin.HeaderField
	}{
		{
			name:         "lowercases and drops host",
			giveCaller:   fields("User-Agent", "u", "Accept", "*/*"),
			giveComputed: fields("Host", "h"),
			want:         fields("user-agent", "u", "accept", "*/*"),
		},
		{
			name:         "drops the caller's host",
			giveCaller:   fields("Host", "c", "Accept", "*/*"),
			giveComputed: fields("Host", "h"),
			want:         fields("accept", "*/*"),
		},
		{
			name: "drops connection-specific fields",
			giveCaller: fields("Connection", "keep-alive", "Keep-Alive", "timeout=5",
				"Proxy-Connection", "keep-alive", "Transfer-Encoding", "chunked",
				"Upgrade", "h2c", "A", "1"),
			want: fields("a", "1"),
		},
		{
			name:       "keeps te trailers and drops other te",
			giveCaller: fields("TE", "Trailers", "te", "gzip"),
			want:       fields("te", "Trailers"),
		},
		{
			name:         "keeps content-length",
			giveTemplate: _dotnet,
			giveComputed: fields("Host", "h", "Content-Length", "5"),
			want:         fields("content-length", "5"),
		},
		{
			name:         "template default after the caller",
			giveTemplate: chrome,
			giveCaller:   fields("accept", "*/*"),
			want:         fields("accept", "*/*", "priority", "u=0, i"),
		},
		{
			name:         "caller's priority stays in the caller's order",
			giveTemplate: chrome,
			giveCaller:   fields("Priority", "u=1", "accept", "*/*"),
			want:         fields("priority", "u=1", "accept", "*/*"),
		},
		{
			name: "pinned default puts the caller's at its place",
			giveTemplate: wiredin.HeaderTemplate{
				_slot,
				{Name: "priority", Value: "u=0, i", Kind: wiredin.FieldDefault, Pin: true},
			},
			giveCaller: fields("Priority", "u=1", "accept", "*/*"),
			want:       fields("accept", "*/*", "priority", "u=1"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MergeH2(nil, tt.giveTemplate, tt.giveCaller, tt.giveComputed)
			if !slices.Equal(got, tt.want) {
				t.Errorf("MergeH2() =\n%v\nwant\n%v", got, tt.want)
			}
		})
	}
}

func TestMergeH2KeepsDst(t *testing.T) {
	dst := fields("Keep", "Me")
	got := MergeH2(dst, nil, fields("Host", "c", "A", "1"), nil)
	want := fields("Keep", "Me", "a", "1")
	if !slices.Equal(got, want) {
		t.Errorf("MergeH2() = %v, want %v", got, want)
	}
}

func TestMergeAllocs(t *testing.T) {
	caller := fields("User-Agent", "u", "Accept", "*/*")
	computed := fields("Host", "h", "Content-Length", "5")
	dst := make([]wiredin.HeaderField, 0, 8)
	allocs := testing.AllocsPerRun(100, func() {
		dst = Merge(dst[:0], _urllib, caller, computed)
	})
	if allocs != 0 {
		t.Errorf("Merge allocates %v times with room in dst, want 0", allocs)
	}
}

// TestSafariWebSocketOrder checks the four orders Safari 27.2 sent a WebSocket's headers in. Over
// plain HTTP it sends no Sec-Fetch headers.
func TestSafariWebSocketOrder(t *testing.T) {
	s, _ := wiredin.HTTPStackByName("safari")
	for _, tt := range []struct {
		name            string
		plain, protocol bool
		want            string
	}{
		{
			name: "wss",
			want: "Origin Pragma Sec-Fetch-Site Sec-WebSocket-Version Sec-Fetch-Mode User-Agent " +
				"Sec-WebSocket-Extensions Cache-Control Sec-Fetch-Dest Accept",
		},
		{
			name: "wss with a subprotocol", protocol: true,
			want: "Origin Pragma Sec-Fetch-Site Sec-WebSocket-Protocol Sec-WebSocket-Version " +
				"Sec-Fetch-Mode User-Agent Sec-WebSocket-Extensions Cache-Control Sec-Fetch-Dest Accept",
		},
		{
			name: "ws", plain: true,
			want: "User-Agent Cache-Control Sec-WebSocket-Version Sec-WebSocket-Extensions Origin " +
				"Pragma Accept",
		},
		{
			name: "ws with a subprotocol", plain: true, protocol: true,
			want: "Origin Pragma Sec-WebSocket-Protocol Sec-WebSocket-Version User-Agent " +
				"Sec-WebSocket-Extensions Cache-Control Accept",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tmpl := s.WebSocket.Headers
			if tt.plain {
				tmpl = ForScheme(tmpl, "http")
			}
			var caller []field
			if tt.protocol {
				caller = []field{{Name: "Sec-WebSocket-Protocol", Value: "chat"}}
			}
			var names []string
			for _, f := range Merge(nil, tmpl, caller, []field{{Name: "Origin", Value: "o"}}) {
				if f.Name == "Accept-Language" {
					break
				}
				names = append(names, f.Name)
			}
			if got := strings.Join(names, " "); got != tt.want {
				t.Errorf("headers = %s\nwant      %s", got, tt.want)
			}
		})
	}
}

// TestSafariRedirectOrder checks a request that follows a redirect, over TLS, as captured.
func TestSafariRedirectOrder(t *testing.T) {
	s, _ := wiredin.HTTPStackByName("safari")
	const want = "Pragma Accept Sec-Fetch-Site Sec-WebSocket-Version Priority " +
		"Sec-WebSocket-Extensions Sec-WebSocket-Protocol Sec-Fetch-Mode Cache-Control Origin " +
		"User-Agent Accept-Language Sec-Fetch-Dest Accept-Encoding Cookie Connection Upgrade"
	caller := []field{{Name: "Cookie", Value: "s=1"}, {Name: "Sec-WebSocket-Protocol", Value: "chat"}}
	var names []string
	for _, f := range Merge(nil, s.WebSocket.RedirectHeaders, caller, []field{{Name: "Origin", Value: "o"}}) {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, " "); got != want {
		t.Errorf("headers\n%s\nwant\n%s", got, want)
	}
}

// TestSafariPlainPostOrder has the headers of a fetch() of Safari 27.2 that posts text over http.
func TestSafariPlainPostOrder(t *testing.T) {
	s, _ := wiredin.HTTPStackByName("safari")
	const want = "Host User-Agent Accept Content-Type Referer Origin Content-Length " +
		"Accept-Language Priority Accept-Encoding Cookie Connection"
	caller := []field{
		{Name: "Content-Type", Value: "text/plain;charset=UTF-8"}, {Name: "Origin", Value: "http://x"},
		{Name: "Referer", Value: "http://x/"}, {Name: "Cookie", Value: "s=1"},
	}
	computed := []field{{Name: "Host", Value: "x"}, {Name: "Content-Length", Value: "3"}}
	var names []string
	for _, f := range Merge(nil, ForScheme(s.H1.BodyHeaders, "http"), caller, computed) {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, " "); got != want {
		t.Errorf("headers\n%s\nwant\n%s", got, want)
	}
}

// TestSafariPlainRedirectOrder has the headers Safari 27.2 sent over ws after one redirect, with
// and without a subprotocol.
func TestSafariPlainRedirectOrder(t *testing.T) {
	s, _ := wiredin.HTTPStackByName("safari")
	for _, protocol := range []string{"", "Sec-WebSocket-Protocol "} {
		want := "Accept Origin Pragma Priority " + protocol + "Sec-WebSocket-Version " +
			"Accept-Language User-Agent Cache-Control Sec-WebSocket-Extensions " +
			"Accept-Encoding Cookie Connection Upgrade"
		caller := []field{{Name: "Cookie", Value: "s=1"}}
		if protocol != "" {
			caller = append(caller, field{Name: strings.TrimSpace(protocol), Value: "chat"})
		}
		tmpl := ForScheme(s.WebSocket.PlainRedirectHeaders, "http")
		var names []string
		for _, f := range Merge(nil, tmpl, caller, []field{{Name: "Origin", Value: "o"}}) {
			names = append(names, f.Name)
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("headers\n%s\nwant\n%s", got, want)
		}
	}
}
