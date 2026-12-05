package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const goPrefix = "src/crypto/tls"

// Split returns the commit that `git subtree split --prefix=src/crypto/tls
// <tag>` makes in the Go clone, fetching the tag if the clone lacks it.
// It is the same algorithm, done in one process: git-subtree's shell takes
// hours on Go's history.
func Split(goDir, tag string) (string, error) {
	if err := haveTag(goDir, tag); err != nil {
		return "", err
	}
	objects, err := git(goDir, "rev-parse", "--git-path", "objects")
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(objects) {
		objects = filepath.Join(goDir, objects)
	}
	s := &splitter{dir: goDir, objects: objects, cache: map[string]string{}, notree: map[string]bool{}, treeOf: map[string]string{}}
	return s.split(tag, goPrefix)
}

// haveTag makes sure the Go clone exists and has tag, fetching it if not.
func haveTag(goDir, tag string) error {
	if _, err := os.Stat(filepath.Join(goDir, ".git")); err != nil {
		return fmt.Errorf("no Go clone at %s (set $WIREDIN_SYNC_GO to use another); create it with: git clone --no-checkout https://go.googlesource.com/go %s", goDir, goDir)
	}
	if _, err := git(goDir, "rev-parse", "--verify", "-q", tag+"^{commit}"); err == nil {
		return nil
	}
	_, err := git(goDir, "fetch", "-q", "--no-tags", "origin", "tag", tag)
	return err
}

type splitter struct {
	dir, objects string
	trees        map[string]string // old commit → tree of the prefix, "" if none
	cache        map[string]string // old commit → new commit
	notree       map[string]bool
	treeOf       map[string]string // new commit → its tree
	latest       string
}

func (s *splitter) split(rev, prefix string) (string, error) {
	list, err := git(s.dir, "rev-list", "--topo-order", "--reverse", "--parents", rev)
	if err != nil {
		return "", err
	}
	type entry struct {
		rev     string
		parents []string
	}
	var entries []entry
	var queries bytes.Buffer
	for _, line := range strings.Split(list, "\n") {
		fs := strings.Fields(line)
		if len(fs) == 0 {
			continue
		}
		entries = append(entries, entry{fs[0], fs[1:]})
		fmt.Fprintf(&queries, "%s:%s\n", fs[0], prefix)
	}
	out, err := gitIn(s.dir, queries.Bytes(), "cat-file", "--batch-check")
	if err != nil {
		return "", err
	}
	lines := strings.Split(out, "\n")
	if len(lines) != len(entries) {
		return "", fmt.Errorf("cat-file answered %d of %d queries", len(lines), len(entries))
	}
	s.trees = make(map[string]string, len(entries))
	for i, l := range lines {
		if fs := strings.Fields(l); len(fs) == 3 && fs[1] == "tree" {
			s.trees[entries[i].rev] = fs[0]
		}
	}
	for _, e := range entries {
		if err := s.process(e.rev, e.parents); err != nil {
			return "", err
		}
	}
	if s.latest == "" {
		return "", fmt.Errorf("no commits of %s have %s", rev, prefix)
	}
	return s.latest, nil
}

// process is git-subtree's process_split_commit.
func (s *splitter) process(rev string, parents []string) error {
	if _, ok := s.cache[rev]; ok {
		return nil
	}
	for _, p := range parents {
		if _, ok := s.cache[p]; !ok && !s.notree[p] {
			if err := s.process(p, nil); err != nil {
				return err
			}
		}
	}
	var newparents []string
	for _, p := range parents {
		if n, ok := s.cache[p]; ok {
			newparents = append(newparents, n)
		}
	}
	tree := s.trees[rev]
	if tree == "" {
		s.notree[rev] = true
		if len(newparents) > 0 {
			s.cache[rev] = rev
		}
		return nil
	}
	newrev, err := s.copyOrSkip(rev, tree, newparents)
	if err != nil {
		return err
	}
	s.cache[rev] = newrev
	s.latest = newrev
	return nil
}

// copyOrSkip is git-subtree's copy_or_skip: reuse a parent whose tree is
// the same, unless that would lose history on another branch.
func (s *splitter) copyOrSkip(rev, tree string, newparents []string) (string, error) {
	var identical, nonidentical string
	var got []string
	copyCommit := false
	for _, p := range newparents {
		ptree, err := s.tree(p)
		if err != nil {
			return "", err
		}
		if ptree == tree {
			if identical != "" {
				base, _ := git(s.dir, "merge-base", identical, p)
				if base == identical {
					identical = p
				} else if base != p {
					copyCommit = true
				}
			} else {
				identical = p
			}
		} else {
			nonidentical = p
		}
		if !slices.Contains(got, p) {
			got = append(got, p)
		}
	}
	if identical != "" && nonidentical != "" {
		n, err := git(s.dir, "rev-list", "--count", identical+".."+nonidentical)
		if err != nil {
			return "", err
		}
		if n != "0" {
			copyCommit = true
		}
	}
	if identical != "" && !copyCommit {
		return identical, nil
	}
	return s.copy(rev, tree, got)
}

func (s *splitter) tree(commit string) (string, error) {
	if t, ok := s.treeOf[commit]; ok {
		return t, nil
	}
	t, err := git(s.dir, "rev-parse", "--verify", commit+"^{tree}")
	if err != nil {
		return "", err
	}
	s.treeOf[commit] = t
	return t, nil
}

// copy is git-subtree's copy_commit: the commit's author, committer and
// message on the new tree and parents, as `git commit-tree` would write them.
func (s *splitter) copy(rev, tree string, parents []string) (string, error) {
	raw, err := exec.Command("git", "-C", s.dir, "cat-file", "commit", rev).Output()
	if err != nil {
		return "", fmt.Errorf("git cat-file commit %s: %v", rev, err)
	}
	header, msg, _ := bytes.Cut(raw, []byte("\n\n"))
	var author, committer string
	for _, l := range strings.Split(string(header), "\n") {
		k, v, _ := strings.Cut(l, " ")
		switch k {
		case "author":
			author, err = reident(v)
		case "committer":
			committer, err = reident(v)
		case "encoding":
			if !strings.EqualFold(v, "utf-8") {
				err = fmt.Errorf("commit %s is in %s; only UTF-8 is supported", rev, v)
			}
		}
		if err != nil {
			return "", err
		}
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "tree %s\n", tree)
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	fmt.Fprintf(&b, "author %s\ncommitter %s\n\n", author, committer)
	b.Write(msg)
	id, err := s.write("commit", b.Bytes())
	if err != nil {
		return "", err
	}
	s.treeOf[id] = tree
	return id, nil
}

// reident rewrites "Name <email> 1700000000 +0130" the way git-subtree's
// round trip does: the shell's read trims whitespace and drops backslashes,
// then git strips "crud" from the ends of the name and email.
func reident(v string) (string, error) {
	lt := strings.IndexByte(v, '<')
	gt := strings.IndexByte(v, '>')
	if lt < 0 || gt < lt {
		return "", fmt.Errorf("bad ident %q", v)
	}
	name := strings.TrimRight(v[:lt], " \t")
	email := v[lt+1 : gt]
	fs := strings.Fields(v[gt+1:])
	if len(fs) != 2 {
		return "", fmt.Errorf("bad ident date %q", v)
	}
	if _, err := strconv.ParseInt(fs[0], 10, 64); err != nil {
		return "", fmt.Errorf("bad ident date %q", v)
	}
	return fmt.Sprintf("%s <%s> %s %s", withoutCrud(shellRead(name)), withoutCrud(shellRead(email)), fs[0], fs[1]), nil
}

func shellRead(s string) string {
	s = strings.Trim(s, " \t\n")
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			if i == len(s) {
				break
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func crud(c byte) bool {
	return c <= 32 || strings.IndexByte(",:;<>\"\\'", c) >= 0
}

// withoutCrud is git's strbuf_addstr_without_crud.
func withoutCrud(s string) string {
	for len(s) > 0 && crud(s[0]) {
		s = s[1:]
	}
	for len(s) > 0 && crud(s[len(s)-1]) {
		s = s[:len(s)-1]
	}
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '<' || r == '>' {
			return -1
		}
		return r
	}, s)
}

// write stores a loose object and returns its id.
func (s *splitter) write(kind string, body []byte) (string, error) {
	obj := append([]byte(fmt.Sprintf("%s %d\x00", kind, len(body))), body...)
	sum := sha1.Sum(obj)
	id := hex.EncodeToString(sum[:])
	path := filepath.Join(s.objects, id[:2], id[2:])
	if _, err := os.Stat(path); err == nil {
		return id, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(obj)
	w.Close()
	tmp, err := os.CreateTemp(filepath.Dir(path), "tmp_obj_")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(z.Bytes()); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		if _, serr := os.Stat(path); serr == nil {
			return id, nil
		}
		return "", err
	}
	return id, nil
}
