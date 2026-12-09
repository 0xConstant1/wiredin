// Command wiredin-api lists the module's public API, one line per exported
// name, field and method, with the fields and methods of types the root
// package aliases from internal packages, which apidiff does not see.
//
//	wiredin-api [dir]                      print the API of the module in dir
//	wiredin-api -base dir [-allow file]    fail on API lines dir has and . lacks
//
// A line that disappears or changes is a breaking change unless the allow
// file lists it.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("wiredin-api", flag.ContinueOnError)
	base := fs.String("base", "", "the module to compare with")
	allow := fs.String("allow", "", "breaking lines to allow, one per line")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	now, err := Snapshot(dir)
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 2
	}
	if *base == "" {
		for _, l := range now {
			fmt.Fprintln(out, l)
		}
		return 0
	}
	old, err := Snapshot(*base)
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 2
	}
	allowed := map[string]bool{}
	if *allow != "" {
		b, err := os.ReadFile(*allow)
		if err != nil {
			fmt.Fprintln(out, "error:", err)
			return 2
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				allowed[l] = true
			}
		}
	}
	removed, added := Diff(old, now)
	for _, l := range added {
		fmt.Fprintln(out, "+", l)
	}
	broken := 0
	for _, l := range removed {
		mark := "-"
		if !allowed[l] {
			mark, broken = "- BREAKING", broken+1
		}
		fmt.Fprintln(out, mark, l)
	}
	if broken > 0 {
		fmt.Fprintf(out, "%d breaking changes; list each line after \"- BREAKING \" in the allow file if it is meant\n", broken)
		return 1
	}
	return 0
}

// Diff returns the lines of old that now lacks and the lines of now that old lacks.
func Diff(old, now []string) (removed, added []string) {
	for _, l := range old {
		if !slices.Contains(now, l) {
			removed = append(removed, l)
		}
	}
	for _, l := range now {
		if !slices.Contains(old, l) {
			added = append(added, l)
		}
	}
	return removed, added
}

// Snapshot type-checks the root package of the module in dir from its
// compiled export data and returns its API lines, sorted.
func Snapshot(dir string) ([]string, error) {
	cmd := exec.Command("go", "list", "-export", "-deps", "-json=ImportPath,Export,Module", ".")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list in %s: %v\n%s", dir, err, stderr.Bytes())
	}
	exports := map[string]string{}
	var root, module string
	d := json.NewDecoder(bytes.NewReader(b))
	for d.More() {
		var p struct {
			ImportPath, Export string
			Module             *struct{ Path string }
		}
		if err := d.Decode(&p); err != nil {
			return nil, err
		}
		exports[p.ImportPath] = p.Export
		root = p.ImportPath // -deps lists the package itself last
		if p.Module != nil {
			module = p.Module.Path
		}
	}
	imp := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) {
		f, ok := exports[path]
		if !ok || f == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(f)
	})
	pkg, err := imp.Import(root)
	if err != nil {
		return nil, err
	}
	return lines(pkg, module), nil
}

func lines(pkg *types.Package, module string) []string {
	// Types of the module's own packages print bare, so moving one between
	// them, or aliasing it, changes no line.
	q := func(p *types.Package) string {
		if p == pkg || p.Path() == module || strings.HasPrefix(p.Path(), module+"/") {
			return ""
		}
		return p.Path()
	}
	ts := func(t types.Type) string { return types.TypeString(t, q) }
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if !obj.Exported() {
			continue
		}
		switch obj := obj.(type) {
		case *types.Const:
			add("const %s %s = %s", name, ts(obj.Type()), obj.Val().ExactString())
		case *types.Var:
			add("var %s %s", name, ts(obj.Type()))
		case *types.Func:
			add("func %s%s", name, sig(obj.Type().(*types.Signature), ts))
		case *types.TypeName:
			typeLines(name, types.Unalias(obj.Type()), ts, add)
		}
	}
	sort.Strings(out)
	return out
}

func typeLines(name string, t types.Type, ts func(types.Type) string, add func(string, ...any)) {
	switch u := t.Underlying().(type) {
	case *types.Struct:
		add("type %s struct", name)
		for i := range u.NumFields() {
			f := u.Field(i)
			if !f.Exported() {
				continue
			}
			kind := "field"
			if f.Embedded() {
				kind = "embed"
			}
			add("%s %s.%s %s", kind, name, f.Name(), ts(f.Type()))
		}
	case *types.Interface:
		var ms []string
		sealed := false
		for i := range u.NumMethods() {
			m := u.Method(i)
			if !m.Exported() {
				sealed = true
				continue
			}
			ms = append(ms, m.Name()+sig(m.Type().(*types.Signature), ts))
		}
		sort.Strings(ms)
		if sealed {
			ms = append(ms, "unexported methods")
		}
		add("type %s interface{%s}", name, strings.Join(ms, "; "))
		return
	default:
		add("type %s %s", name, ts(u))
	}
	if _, ok := t.(*types.Named); !ok {
		return
	}
	value := types.NewMethodSet(t)
	for _, set := range []struct {
		prefix string
		ms     *types.MethodSet
	}{{"", value}, {"*", types.NewMethodSet(types.NewPointer(t))}} {
		for i := range set.ms.Len() {
			m := set.ms.At(i).Obj()
			if !m.Exported() || set.prefix == "*" && value.Lookup(m.Pkg(), m.Name()) != nil {
				continue
			}
			add("method %s%s.%s%s", set.prefix, name, m.Name(), sig(m.Type().(*types.Signature), ts))
		}
	}
}

// sig prints a signature without its parameter names, which callers never
// depend on.
func sig(s *types.Signature, ts func(types.Type) string) string {
	unnamed := func(t *types.Tuple) *types.Tuple {
		vs := make([]*types.Var, t.Len())
		for i := range vs {
			vs[i] = types.NewParam(token.NoPos, nil, "", t.At(i).Type())
		}
		return types.NewTuple(vs...)
	}
	plain := types.NewSignatureType(nil, nil, nil, unnamed(s.Params()), unnamed(s.Results()), s.Variadic())
	return strings.TrimPrefix(ts(plain), "func")
}
