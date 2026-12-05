package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	mirrorDir  = "internal/gotls"
	marker     = "// [wiredin]"
	hunkBudget = 150
)

type Problem struct {
	File string
	Line int
	Msg  string
}

func (p Problem) String() string {
	if p.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Msg)
	}
	return fmt.Sprintf("%s: %s", p.File, p.Msg)
}

// ours reports whether a path in the mirror is our own file, never synced.
func ours(p string) bool {
	return strings.HasPrefix(p, "u_") || strings.HasPrefix(p, "testdata/u")
}

// Check compares the go-upstream commit HEAD merged (go-upstream itself if
// HEAD merged none) with internal/gotls in the working tree and enforces the
// hunk rules. A go-upstream that moved ahead for an unmerged sync is ignored.
func Check(repo string) ([]Problem, error) {
	base, err := git(repo, "merge-base", "HEAD", "go-upstream")
	if err != nil || base == "" {
		base = "go-upstream"
	}
	list, err := git(repo, "ls-tree", "-r", "--name-only", base)
	if err != nil {
		return nil, err
	}
	var upstream []string
	for _, p := range strings.Split(list, "\n") {
		if p != "" && !ours(p) {
			upstream = append(upstream, p)
		}
	}
	pristine, err := readBlobs(repo, base, upstream)
	if err != nil {
		return nil, err
	}
	listed, err := loadHunks(filepath.Join(repo, "upstream", "hunks.txt"))
	if err != nil {
		return nil, err
	}
	var ps []Problem
	changed := 0
	for _, p := range upstream {
		file := mirrorDir + "/" + p
		mine, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(file)))
		if errors.Is(err, fs.ErrNotExist) {
			ps = append(ps, Problem{File: file, Msg: "in go-upstream but missing here"})
			continue
		}
		if err != nil {
			return nil, err
		}
		want, got := lf(pristine[p]), lf(mine)
		if bytes.Equal(want, got) {
			continue
		}
		hunks, err := diffHunks(want, got)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		funcs := enclosing(p, got)
		for _, h := range hunks {
			changed += len(h.added) + h.removed
			if len(h.added) == 0 {
				ps = append(ps, Problem{File: file, Line: h.line, Msg: "removes Go's lines without adding a " + marker + " line"})
				continue
			}
			bad := false
			for i, l := range h.added {
				if !strings.Contains(l, marker) {
					ps = append(ps, Problem{File: file, Line: h.line + i, Msg: "added line without " + marker})
					bad = true
				}
			}
			if key := p + " " + funcs(h.line); !bad && !listed[key] {
				ps = append(ps, Problem{File: file, Line: h.line, Msg: fmt.Sprintf("hunk %q is not listed in upstream/hunks.txt", key)})
			}
		}
	}
	extra, err := extraFiles(repo, upstream)
	if err != nil {
		return nil, err
	}
	for _, p := range extra {
		ps = append(ps, Problem{File: mirrorDir + "/" + p, Msg: "not in go-upstream (our files are u_*.go and testdata/u*)"})
	}
	if changed > hunkBudget {
		ps = append(ps, Problem{File: mirrorDir, Msg: fmt.Sprintf("changes %d lines of Go's files; the budget is %d", changed, hunkBudget)})
	}
	return ps, nil
}

func lf(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }

func loadHunks(p string) (map[string]bool, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, line := range strings.Split(string(lf(b)), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if fs := strings.Fields(line); len(fs) == 2 {
			m[fs[0]+" "+fs[1]] = true
		}
	}
	return m, nil
}

// readBlobs reads rev:path for each path in one git process.
func readBlobs(repo, rev string, paths []string) (map[string][]byte, error) {
	var q bytes.Buffer
	for _, p := range paths {
		fmt.Fprintf(&q, "%s:%s\n", rev, p)
	}
	cmd := exec.Command("git", "cat-file", "--batch")
	cmd.Dir = repo
	cmd.Stdin = &q
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file --batch: %v", err)
	}
	r := bufio.NewReader(bytes.NewReader(out))
	m := make(map[string][]byte, len(paths))
	for _, p := range paths {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		fs := strings.Fields(hdr)
		if len(fs) != 3 {
			return nil, fmt.Errorf("%s:%s: %s", rev, p, strings.TrimSpace(hdr))
		}
		n, _ := strconv.Atoi(fs[2])
		body := make([]byte, n+1)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		m[p] = body[:n]
	}
	return m, nil
}

type hunk struct {
	line    int // first line in our file
	added   []string
	removed int
}

var hunkHeader = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// diffHunks diffs Go's file against ours with git diff --no-index -U0.
func diffHunks(want, got []byte) ([]hunk, error) {
	dir, err := os.MkdirTemp("", "wiredin-sync-diff")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.WriteFile(a, want, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(b, got, 0o644); err != nil {
		return nil, err
	}
	cmd := exec.Command("git", "-c", "core.autocrlf=false", "diff", "--no-index", "--no-color", "--unified=0", a, b)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1) {
		return nil, fmt.Errorf("git diff --no-index: %v", err)
	}
	var hs []hunk
	for _, l := range strings.Split(string(out), "\n") {
		if m := hunkHeader.FindStringSubmatch(l); m != nil {
			start, _ := strconv.Atoi(m[2])
			if m[3] == "0" {
				start++ // a pure deletion is reported at the line before it
			}
			hs = append(hs, hunk{line: start})
			continue
		}
		if len(hs) == 0 || l == "" {
			continue
		}
		h := &hs[len(hs)-1]
		switch l[0] {
		case '+':
			h.added = append(h.added, l[1:])
		case '-':
			h.removed++
		}
	}
	return hs, nil
}

// enclosing returns a function naming the func declaration around a line of
// a Go file ("Type.Method" for methods), or "decl" outside any.
func enclosing(name string, src []byte) func(line int) string {
	type span struct {
		from, to int
		name     string
	}
	var spans []span
	if path.Ext(name) == ".go" {
		fset := token.NewFileSet()
		if f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution); err == nil {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				n := fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) == 1 {
					n = recvName(fd.Recv.List[0].Type) + "." + n
				}
				spans = append(spans, span{fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line, n})
			}
		}
	}
	return func(line int) string {
		for _, s := range spans {
			if s.from <= line && line <= s.to {
				return s.name
			}
		}
		return "decl"
	}
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.IndexExpr:
		return recvName(t.X)
	case *ast.IndexListExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	}
	return "?"
}

// extraFiles lists files in the mirror that go-upstream does not have.
func extraFiles(repo string, upstream []string) ([]string, error) {
	root := filepath.Join(repo, filepath.FromSlash(mirrorDir))
	var extra []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if !ours(rel) && !slices.Contains(upstream, rel) {
			extra = append(extra, rel)
		}
		return nil
	})
	return extra, err
}
