package main

import (
	"embed"
	"encoding/hex"
	"strings"

	wiredin "github.com/0xConstant1/wiredin"
)

// ClientHellos the stack reference clients sent to the control probe.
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

// .NET on Linux is OpenSSL 3, but sends no alert when the server closes
// mid-handshake and abandons a renegotiation that application data
// interleaves.
func dotNetStack() wiredin.Stack {
	s := wiredin.OpenSSL3()
	delete(s.Alerts, wiredin.FailureHandshakeEOF)
	s.RenegAppData = false
	s.RenegAppDataAbort = true
	return s
}

func noResumeOpenSSL() wiredin.Stack {
	s := wiredin.OpenSSL3()
	s.Resumption = wiredin.ResumeNever
	return s
}

// curl calls SSL_shutdown before it closes.
func curlStack() wiredin.Stack {
	s := noResumeOpenSSL()
	s.NoCloseNotify = false
	return s
}

var profiles = map[string]func() wiredin.Profile{
	"chrome":  wiredin.Chrome,
	"firefox": wiredin.Firefox,
	"dotnet":  captured("dotnet", dotNetStack()),
	"okhttp":  captured("okhttp", wiredin.SunJSSE25()),
	"python":  captured("python", noResumeOpenSSL()),
	"curl":    captured("curl", curlStack()),
}

// oneShot profiles take a fresh client per URL and close it after the
// response, as urllib (which also asks the server to close) and a curl
// process per URL do.
var oneShot = map[string]bool{"python": true, "curl": true}

// The .NET and JVM reference processes exit with their pooled connections
// still open.
var leaveOpen = map[string]bool{"dotnet": true, "okhttp": true}
