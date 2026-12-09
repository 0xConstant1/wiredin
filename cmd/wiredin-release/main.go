// Command wiredin-release works out a release from the commits since the
// last tag.
//
//	wiredin-release next -from v0.4.0           print the next version (exit 3: nothing to release)
//	wiredin-release presets-only -from v0.4.0   exit 0 if every commit is a preset update
//	wiredin-release notes -from v0.4.0          print the release notes
//
// Versions follow the commit subjects: any feat or breaking change raises
// the minor version (the major while it is 0), anything else the patch.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(out, "usage: wiredin-release next|presets-only|notes -from <tag>")
		return 2
	}
	fs := flag.NewFlagSet("wiredin-release "+args[0], flag.ContinueOnError)
	from := fs.String("from", "", "the last release's tag")
	to := fs.String("to", "HEAD", "the commit to release")
	repo := fs.String("repo", ".", "the repository")
	if err := fs.Parse(args[1:]); err != nil || *from == "" {
		return 2
	}
	subjects, err := Subjects(*repo, *from, *to)
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	switch args[0] {
	case "next":
		v, err := Next(*from, subjects)
		if err != nil {
			fmt.Fprintln(out, "error:", err)
			return 1
		}
		if v == "" {
			return 3
		}
		fmt.Fprintln(out, v)
	case "presets-only":
		if !PresetsOnly(subjects) {
			return 1
		}
	case "notes":
		notes, err := Notes(*repo, *from, *to)
		if err != nil {
			fmt.Fprintln(out, "error:", err)
			return 1
		}
		fmt.Fprint(out, notes)
	default:
		return 2
	}
	return 0
}
