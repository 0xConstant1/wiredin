// Command wiredin-sync mirrors Go's crypto/tls into internal/gotls and checks
// the edits we make to it.
//
//	wiredin-sync update <go1.X.Y>   sync to a Go release
//	wiredin-sync update -continue   finish a sync stopped by conflicts
//	wiredin-sync check [-shims]     check the mirror's hunks (and the shims' Go sources)
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
	repo, err := git(".", "rev-parse", "--show-toplevel")
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 2
	}
	switch {
	case len(args) == 2 && args[0] == "update" && args[1] == "-continue":
		err = Continue(repo)
	case len(args) == 2 && args[0] == "update":
		err = Update(repo, goDir(), args[1])
	case len(args) >= 1 && args[0] == "check":
		return runCheck(repo, args[1:], out)
	default:
		fmt.Fprintln(out, "usage: wiredin-sync update <go1.X.Y> | update -continue | check [-shims]")
		return 2
	}
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	return 0
}

func runCheck(repo string, args []string, out io.Writer) int {
	ps, err := Check(repo)
	if err == nil && len(args) == 1 && args[0] == "-shims" {
		var more []Problem
		more, err = CheckShims(repo, goDir())
		ps = append(ps, more...)
	} else if err == nil && len(args) > 0 {
		err = fmt.Errorf("unknown check flags %q", args)
	}
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 2
	}
	for _, p := range ps {
		fmt.Fprintln(out, p)
	}
	if len(ps) > 0 {
		return 1
	}
	return 0
}
