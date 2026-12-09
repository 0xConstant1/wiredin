// Command wiredin-fresh captures current browsers' ClientHellos and updates
// the presets from them.
//
//	wiredin-fresh capture -browser chrome -exe google-chrome -out dir
//	wiredin-fresh update -browser chrome -captures dir [-repo .] [-summary file]
//
// update prints outcome=<same|added|new|conflict|split> and subject=<commit
// subject> lines, for a workflow's GITHUB_OUTPUT, and appends the pull
// request text to the summary file.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(out, "usage: wiredin-fresh capture|update [flags]")
		return 2
	}
	fs := flag.NewFlagSet("wiredin-fresh "+args[0], flag.ContinueOnError)
	browser := fs.String("browser", "", "chrome, edge, firefox or safari")
	switch args[0] {
	case "capture":
		exe := fs.String("exe", "", "the browser to run")
		dir := fs.String("out", "", "where to write the captures")
		host := fs.String("host", "localhost", "the name the browser connects to; it must resolve to 127.0.0.1")
		profiles := fs.Int("profiles", 0, "fresh profiles to capture from (default 6 for Chrome and Edge, whose experiments vary by profile, 2 otherwise)")
		tabs := fs.Int("tabs", 0, "addresses each launch opens, one connection each (default 1 for Chrome and Edge, 4 otherwise)")
		wait := fs.Duration("wait", 12*time.Second, "how long each capture launch runs")
		warmup := fs.Duration("warmup", 40*time.Second, "how long Chrome's first launch runs to fetch its experiment seed")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		chromium := *browser == "chrome" || *browser == "edge"
		if *profiles == 0 {
			*profiles = 2
			if chromium {
				*profiles = 6
			}
		}
		if *tabs == 0 {
			*tabs = 4
			if chromium {
				*tabs = 1
			}
		}
		n, err := Capture(CaptureOptions{Browser: *browser, Exe: *exe, Out: *dir, Host: *host, Profiles: *profiles, Tabs: *tabs, Wait: *wait, Warmup: *warmup})
		if err != nil {
			fmt.Fprintln(out, "error:", err)
			return 1
		}
		fmt.Fprintf(out, "%d hellos\n", n)
	case "update":
		dir := fs.String("captures", "", "the capture directory")
		repo := fs.String("repo", ".", "the repository")
		summary := fs.String("summary", "", "file to append the pull request text to")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		r, err := Update(*repo, *browser, *dir)
		if err != nil {
			fmt.Fprintln(out, "error:", err)
			return 1
		}
		if *summary != "" && r.Summary != "" {
			f, err := os.OpenFile(*summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				fmt.Fprintln(out, "error:", err)
				return 1
			}
			fmt.Fprintln(f, r.Summary)
			f.Close()
		}
		fmt.Fprintf(out, "outcome=%s\nsubject=%s\n", r.Outcome, r.Subject)
	default:
		fmt.Fprintln(out, "usage: wiredin-fresh capture|update [flags]")
		return 2
	}
	return 0
}
