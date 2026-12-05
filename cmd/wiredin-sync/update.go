package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Update syncs internal/gotls to a Go release tag. Each step is skipped when
// already done, so an interrupted or repeated update is safe.
func Update(repo, goDir, tag string) error {
	st, err := git(repo, "status", "--porcelain", "--untracked-files=no", "--", ".", ":!upstream/splits.txt")
	if err != nil {
		return err
	}
	if st != "" {
		return errors.New("the working tree has uncommitted changes; commit or stash them first")
	}
	split, err := splitFor(repo, goDir, tag)
	if err != nil {
		return err
	}
	if err := buildUpstream(repo, split, tag); err != nil {
		return err
	}
	if err := mergeUpstream(repo, tag); err != nil {
		return err
	}
	return finish(repo, tag)
}

// Continue finishes an update stopped by merge conflicts once they are resolved.
func Continue(repo string) error {
	state, err := statePath(repo)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(state)
	if err != nil {
		return errors.New("no wiredin-sync update to continue")
	}
	tag := strings.TrimSpace(string(b))
	if u, err := git(repo, "diff", "--name-only", "--diff-filter=U"); err != nil {
		return err
	} else if u != "" {
		return fmt.Errorf("still unmerged:\n  %s", strings.ReplaceAll(u, "\n", "\n  "))
	}
	if _, err := git(repo, "rev-parse", "-q", "--verify", "MERGE_HEAD"); err == nil {
		if _, err := git(repo, "commit", "-q", "--no-edit"); err != nil {
			return err
		}
	}
	return finish(repo, tag)
}

func statePath(repo string) (string, error) {
	p, err := git(repo, "rev-parse", "--git-path", "wiredin-sync-state")
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(repo, p)
	}
	return p, nil
}

// splitFor returns the split of tag, fetched into repo and recorded in
// upstream/splits.txt.
func splitFor(repo, goDir, tag string) (string, error) {
	splitsFile := filepath.Join(repo, "upstream", "splits.txt")
	recorded, err := readPairs(splitsFile)
	if err != nil {
		return "", err
	}
	known, ok := recorded[tag]
	if ok {
		if _, err := git(repo, "cat-file", "-e", known+"^{commit}"); err == nil {
			return known, nil
		}
	}
	split, err := Split(goDir, tag)
	if err != nil {
		return "", err
	}
	if ok && split != known {
		return "", fmt.Errorf("the split of %s is %s, but upstream/splits.txt records %s", tag, split, known)
	}
	ref := "refs/wiredin-sync/" + tag
	if _, err := git(goDir, "update-ref", ref, split); err != nil {
		return "", err
	}
	if _, err := git(repo, "fetch", "-q", "--no-tags", goDir, ref); err != nil {
		return "", err
	}
	if !ok {
		if err := os.MkdirAll(filepath.Dir(splitsFile), 0o755); err != nil {
			return "", err
		}
		f, err := os.OpenFile(splitsFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(f, "%s %s\n", tag, split)
		if err := f.Close(); err != nil {
			return "", err
		}
	}
	return split, nil
}

// readPairs reads "<key> <value>" lines, ignoring # comments.
func readPairs(p string) (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if fs := strings.Fields(line); len(fs) == 2 {
			m[fs[0]] = fs[1]
		}
	}
	return m, nil
}

func readLines(p string) ([]string, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l, _, _ = strings.Cut(l, "#")
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

func excluded(p string, globs []string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
		if ok, _ := path.Match(g, path.Base(p)); ok {
			return true
		}
	}
	return false
}

// buildUpstream commits the split's files, minus exclusions and with
// imports rewritten, to go-upstream: a merge of the previous go-upstream and
// the split, so Go's history stays reachable. With the split already merged,
// it commits only if the exclusions or import rules changed the tree.
func buildUpstream(repo, split, tag string) error {
	prev, err := git(repo, "rev-parse", "-q", "--verify", "refs/heads/go-upstream")
	hasPrev := err == nil
	splitMerged := false
	if hasPrev {
		_, err := git(repo, "merge-base", "--is-ancestor", split, prev)
		splitMerged = err == nil
	}
	imports, err := LoadImportMap(filepath.Join(repo, "upstream", "imports.txt"))
	if errors.Is(err, fs.ErrNotExist) {
		imports, err = map[string]string{}, nil
	}
	if err != nil {
		return err
	}
	globs, err := readLines(filepath.Join(repo, "upstream", "exclude.txt"))
	if err != nil {
		return err
	}
	list, err := git(repo, "ls-tree", "-r", "-z", split)
	if err != nil {
		return err
	}
	type entry struct{ mode, oid, path string }
	var entries []entry
	var goFiles []string
	for _, rec := range strings.Split(list, "\x00") {
		meta, p, ok := strings.Cut(rec, "\t")
		fs := strings.Fields(meta)
		if !ok || len(fs) != 3 || fs[1] != "blob" || excluded(p, globs) {
			continue
		}
		entries = append(entries, entry{fs[0], fs[2], p})
		if strings.HasSuffix(p, ".go") {
			goFiles = append(goFiles, p)
		}
	}
	srcs, err := readBlobs(repo, split, goFiles)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "wiredin-sync-upstream")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var rewritten []int
	var paths strings.Builder
	for i, e := range entries {
		src, ok := srcs[e.path]
		if !ok {
			continue
		}
		out, err := RewriteImports(e.path, src, imports)
		if err != nil {
			return err
		}
		if string(out) == string(src) {
			continue
		}
		f := filepath.Join(tmp, fmt.Sprint(i))
		if err := os.WriteFile(f, out, 0o644); err != nil {
			return err
		}
		rewritten = append(rewritten, i)
		paths.WriteString(f + "\n")
	}
	if len(rewritten) > 0 {
		oids, err := gitIn(repo, []byte(paths.String()), "hash-object", "-w", "--no-filters", "--stdin-paths")
		if err != nil {
			return err
		}
		for j, oid := range strings.Fields(oids) {
			entries[rewritten[j]].oid = oid
		}
	}
	var info strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&info, "%s %s\t%s\x00", e.mode, e.oid, e.path)
	}
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(tmp, "index")}
	if _, err := gitEnv(repo, env, []byte(info.String()), "update-index", "-z", "--index-info"); err != nil {
		return err
	}
	tree, err := gitEnv(repo, env, nil, "write-tree")
	if err != nil {
		return err
	}
	if splitMerged {
		if prevTree, err := git(repo, "rev-parse", prev+"^{tree}"); err == nil && prevTree == tree {
			return nil
		}
	}
	args := []string{"commit-tree", tree, "-m", "sync: " + tag}
	if hasPrev {
		args = append(args, "-p", prev)
	}
	if !splitMerged {
		args = append(args, "-p", split)
	}
	c, err := git(repo, args...)
	if err != nil {
		return err
	}
	_, err = git(repo, "update-ref", "refs/heads/go-upstream", c)
	return err
}

// mergeUpstream brings go-upstream into internal/gotls: added the first
// time, a subtree merge after.
func mergeUpstream(repo, tag string) error {
	if _, err := git(repo, "merge-base", "--is-ancestor", "go-upstream", "HEAD"); err == nil {
		return nil
	}
	if present, err := git(repo, "ls-tree", "HEAD", mirrorDir); err != nil {
		return err
	} else if present == "" {
		head, err := git(repo, "rev-parse", "HEAD")
		if err != nil {
			return err
		}
		if _, err := git(repo, "read-tree", "--prefix="+mirrorDir+"/", "-u", "go-upstream"); err != nil {
			return err
		}
		tree, err := git(repo, "write-tree")
		if err != nil {
			return err
		}
		c, err := git(repo, "commit-tree", tree, "-p", head, "-p", "go-upstream", "-m", "sync: add "+tag)
		if err != nil {
			return err
		}
		_, err = git(repo, "update-ref", "HEAD", c, head)
		return err
	}
	_, mergeErr := git(repo, "merge", "-q", "--no-ff", "--no-edit", "-Xsubtree="+mirrorDir, "-m", "sync: merge "+tag, "go-upstream")
	if mergeErr == nil {
		return nil
	}
	u, err := git(repo, "diff", "--name-only", "--diff-filter=U")
	if err != nil || u == "" {
		return mergeErr
	}
	state, err := statePath(repo)
	if err != nil {
		return err
	}
	if err := os.WriteFile(state, []byte(tag+"\n"), 0o644); err != nil {
		return err
	}
	return fmt.Errorf("merging %s conflicts in:\n  %s\nresolve, then run wiredin-sync update -continue", tag, strings.ReplaceAll(u, "\n", "\n  "))
}

var goLine = regexp.MustCompile(`(?m)^go [0-9.]+(\r?)$`)

// finish records the version, checks the mirror and commits.
func finish(repo, tag string) error {
	if err := os.WriteFile(filepath.Join(repo, "upstream", "VERSION"), []byte(tag+"\n"), 0o644); err != nil {
		return err
	}
	files := []string{"upstream/VERSION", "upstream/splits.txt"}
	mod := filepath.Join(repo, "go.mod")
	if b, err := os.ReadFile(mod); err == nil {
		b = goLine.ReplaceAll(b, []byte("go "+strings.TrimPrefix(tag, "go")+"$1"))
		if err := os.WriteFile(mod, b, 0o644); err != nil {
			return err
		}
		files = append(files, "go.mod")
	}
	ps, err := Check(repo)
	if err != nil {
		return err
	}
	if len(ps) > 0 {
		var b strings.Builder
		for _, p := range ps {
			b.WriteString("\n  " + p.String())
		}
		return fmt.Errorf("the synced mirror fails check:%s\nfix them, then run wiredin-sync update %s again", b.String(), tag)
	}
	if _, err := git(repo, append([]string{"add", "--"}, files...)...); err != nil {
		return err
	}
	if _, err := git(repo, "diff", "--cached", "--quiet"); err != nil {
		if _, err := git(repo, "commit", "-q", "-m", "sync: "+tag); err != nil {
			return err
		}
	}
	if state, err := statePath(repo); err == nil {
		os.Remove(state)
	}
	return nil
}
