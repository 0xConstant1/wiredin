package main

import (
	"embed"
	"encoding/hex"
	"strings"

	wiredin "github.com/0xConstant1/wiredin"
)

// The ClientHello curl sent to the control probe; the other stack profiles
// are presets.
//
//go:embed hellos/*.hex
var hellos embed.FS

func captured(name string, stack wiredin.Stack) func() wiredin.Profile {
	b, err := hellos.ReadFile("hellos/" + name + ".hex")
	if err != nil {
		panic(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		panic(err)
	}
	if _, err := wiredin.ParseClientHello(raw); err != nil {
		panic(name + ": " + err.Error())
	}
	return func() wiredin.Profile {
		return wiredin.Profile{Name: name, Stack: stack, Spec: func() *wiredin.ClientHelloSpec {
			s, _ := wiredin.ParseClientHello(raw)
			return s
		}}
	}
}

// curl calls SSL_shutdown before it closes and keeps no sessions.
func curlStack() wiredin.Stack {
	s := wiredin.OpenSSL3()
	s.Resumption = wiredin.ResumeNever
	s.NoCloseNotify = false
	return s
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
	"dotnet":  preset("dotnet-10"),
	"dotnet6": preset("dotnet-6"),
	"okhttp":  preset("okhttp-jvm-25"),
	"python":  preset("python-urllib-3.14"),
	"openssl": plainOpenSSL,
	"curl":    captured("curl", curlStack()),
}

// oneShot profiles take a fresh client per URL and close it after the
// response, as urllib (which also asks the server to close), the openssl
// reference client and a
// curl process per URL do.
var oneShot = map[string]bool{"python": true, "curl": true, "openssl": true}

// The .NET and JVM reference processes exit with their pooled connections
// still open.
var leaveOpen = map[string]bool{"dotnet": true, "dotnet6": true, "okhttp": true}
