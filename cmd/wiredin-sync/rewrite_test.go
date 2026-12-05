package main

import (
	"bytes"
	"strings"
	"testing"
)

var testMap = map[string]string{
	"internal/godebug":            "github.com/0xConstant1/wiredin/internal/shim/godebug",
	"crypto/internal/fips140/aes": "github.com/0xConstant1/wiredin/internal/shim/fipsaes",
}

const rewriteSrc = `package tls

import (
	"crypto/hpke"
	fipsaes "crypto/internal/fips140/aes"
	"internal/godebug"

	"golang.org/x/crypto/cryptobyte"
)

var s = "internal/godebug" // not an import
`

func TestRewriteOnlyPaths(t *testing.T) {
	out, err := RewriteImports("a.go", []byte(rewriteSrc), testMap)
	if err != nil {
		t.Fatal(err)
	}
	back := bytes.Replace(out, []byte(`"`+testMap["internal/godebug"]+`"`), []byte(`"internal/godebug"`), 1)
	back = bytes.Replace(back, []byte(`"`+testMap["crypto/internal/fips140/aes"]+`"`), []byte(`"crypto/internal/fips140/aes"`), 1)
	if string(back) != rewriteSrc {
		t.Fatalf("other bytes changed:\n%s", out)
	}
	if !bytes.Contains(out, []byte(`fipsaes "github.com/0xConstant1/wiredin/internal/shim/fipsaes"`)) {
		t.Fatalf("aliased import not rewritten:\n%s", out)
	}
	if !bytes.Contains(out, []byte(`var s = "internal/godebug"`)) {
		t.Fatal("rewrote a string that is not an import")
	}
}

func TestRewriteUnmapped(t *testing.T) {
	src := "package tls\n\nimport \"crypto/internal/fips140/hkdf\"\n"
	_, err := RewriteImports("key_schedule.go", []byte(src), testMap)
	if err == nil || !strings.Contains(err.Error(), "crypto/internal/fips140/hkdf") || !strings.Contains(err.Error(), "key_schedule.go") {
		t.Fatalf("got %v", err)
	}
}

func TestRewriteKeepsPublic(t *testing.T) {
	src := "package tls\n\nimport (\n\t\"crypto/hpke\"\n\t\"golang.org/x/crypto/cryptobyte\"\n)\n"
	out, err := RewriteImports("a.go", []byte(src), testMap)
	if err != nil || string(out) != src {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestLoadImportMap(t *testing.T) {
	m, err := LoadImportMap("../../upstream/imports.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 13 {
		t.Fatalf("%d entries", len(m))
	}
	if m["internal/cpu"] != "golang.org/x/sys/cpu" || m["crypto/internal/fips140/aes"] != "github.com/0xConstant1/wiredin/internal/shim/fipsaes" {
		t.Fatalf("got %v", m)
	}
}

func TestRewritePerFile(t *testing.T) {
	m := map[string]string{"cipher_suites.go:crypto/aes": "example.com/shim/aes"}
	src := []byte("package tls\n\nimport \"crypto/aes\"\n")
	a, _ := RewriteImports("cipher_suites.go", src, m)
	b, _ := RewriteImports("ticket.go", src, m)
	if !strings.Contains(string(a), "example.com/shim/aes") || string(b) != string(src) {
		t.Fatalf("%s\n%s", a, b)
	}
}

func TestLoadImportMapPerFile(t *testing.T) {
	m, err := LoadImportMap("../../upstream/imports.txt")
	if err != nil {
		t.Fatal(err)
	}
	if m["cipher_suites.go:crypto/aes"] != "github.com/0xConstant1/wiredin/internal/shim/aes" || m["crypto/aes"] != "" {
		t.Fatalf("got %v", m)
	}
}
