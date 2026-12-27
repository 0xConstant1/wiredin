package main

import (
	"strings"

	wiredin "github.com/0xConstant1/wiredin"
)

// curlHTTP1 is curl with --http1.1, as the TLS script runs it.
func curlHTTP1() wiredin.Profile {
	p := preset("curl-8.23")()
	hello := p.Spec
	p.Spec = func() *wiredin.ClientHelloSpec {
		s := hello()
		for _, e := range s.Extensions {
			if a, ok := e.(*wiredin.ALPNExtension); ok {
				a.Protocols = []string{"http/1.1"}
			}
		}
		return s
	}
	return p
}

func preset(name string) func() wiredin.Profile {
	if _, err := wiredin.Preset(name); err != nil {
		panic(err)
	}
	return func() wiredin.Profile { p, _ := wiredin.Preset(name); return p }
}

// The openssl reference client sends OpenSSL's default hello from a new
// context per connection, and close_notify before it closes.
func plainOpenSSL() wiredin.Profile {
	p := preset("openssl-3.5")()
	p.Stack.Resumption = wiredin.ResumeNever
	p.Stack.NoCloseNotify = false
	return p
}

var profiles = map[string]func() wiredin.Profile{
	"chrome":  wiredin.Chrome,
	"firefox": wiredin.Firefox,
	"edge":    wiredin.Edge,
	"safari":  wiredin.Safari,

	"chrome-android": wiredin.ChromeAndroid,
	"android-okhttp": wiredin.Android,

	"dotnet":  preset("dotnet-10"),
	"dotnet6": preset("dotnet-6"),
	"okhttp":  preset("okhttp-jvm-25"),
	"python":  preset("python-urllib-3.14"),
	"openssl": plainOpenSSL,
	"curl":    curlHTTP1,
}

// _navSuffix marks a browser profile that navigates instead of fetching.
const _navSuffix = "-nav"

// httpProfile is the profile LAB_HTTP builds its httpc.Client from. The reference curl
// offers h2 in this mode.
func httpProfile(name string) wiredin.Profile {
	if name == "curl" {
		return preset("curl-8.23")()
	}
	base, nav := strings.CutSuffix(name, _navSuffix)
	p := profiles[base]()
	if nav {
		p.HTTP, _ = wiredin.HTTPStackByName(name)
	}
	return p
}

// oneShot profiles take a fresh client per URL and close it after the
// response, as urllib (which also asks the server to close), the openssl
// reference client and a
// curl process per URL do.
var oneShot = map[string]bool{"python": true, "curl": true, "openssl": true}

// The .NET, JVM and Android reference processes exit with their pooled connections
// still open.
var leaveOpen = map[string]bool{"dotnet": true, "dotnet6": true, "okhttp": true, "android-okhttp": true}
