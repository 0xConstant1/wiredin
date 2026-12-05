package main

import (
	"bufio"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
)

// LoadImportMap reads "<go import path> <our import path> [<file>,...]"
// lines; # comments and blank lines are allowed. A mapping limited to files
// is keyed "<file>:<go import path>".
func LoadImportMap(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fs := strings.Fields(line)
		switch len(fs) {
		case 0:
		case 2:
			m[fs[0]] = fs[1]
		case 3:
			for _, file := range strings.Split(fs[2], ",") {
				m[file+":"+fs[0]] = fs[1]
			}
		default:
			return nil, fmt.Errorf("%s:%d: want <go import path> <our import path> [<file>,...]", path, n)
		}
	}
	return m, sc.Err()
}

var internalPrefixes = []string{"internal/", "crypto/internal/", "vendor/", "crypto/tls/internal/"}

// RewriteImports replaces only the string literals of mapped import paths,
// byte for byte; a mapping for this file wins over a general one. A
// Go-internal import with no mapping is an error.
func RewriteImports(name string, src []byte, m map[string]string) ([]byte, error) {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	type edit struct {
		at, end int
		with    string
	}
	var edits []edit
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		to, ok := m[name+":"+path]
		if !ok {
			to, ok = m[path]
		}
		if !ok {
			for _, p := range internalPrefixes {
				if strings.HasPrefix(path, p) {
					return nil, fmt.Errorf("%s: import %q has no mapping in upstream/imports.txt", name, path)
				}
			}
			continue
		}
		at := int(imp.Path.Pos()) - 1
		edits = append(edits, edit{at, at + len(imp.Path.Value), strconv.Quote(to)})
	}
	out := slices.Clone(src)
	for _, e := range slices.Backward(edits) {
		out = slices.Concat(out[:e.at], []byte(e.with), out[e.end:])
	}
	return out, nil
}
