# Contributing

How the presets are kept current and released, and how wiredin follows Go. To run
the lab or add a capture, see [conformance/README.md](conformance/README.md).

## Preset updates and releases

Every Monday the `Preset freshness` workflow installs current Google Chrome,
Microsoft Edge and Firefox on Linux (desktop Chrome and Edge send the same
hello on every platform; Chrome for Testing does not) and captures
hellos from fresh profiles with `cmd/wiredin-fresh`: six profiles for
Chrome and Edge, whose experiments are assigned per profile, and two
launches that each open four addresses for Firefox. It also captures
Safari on GitHub's newest macOS runner; each browser runs in its own job. Safari's TLS comes
with the operating system, so Safari presets are numbered by Apple's OS
version (`safari-26` is Safari on macOS and iOS 26, which send the same
hello), and a new Safari pin appears when the runner moves to a new macOS.
The captures are compared with the presets:

- a new version with a known hello is added to that preset's versions;
- a changed hello becomes a new preset file, with its capture and a diff,
  and the previous version stays pinnable;
- either way the preset keeps its HTTP stack, `User-Agent` included: the job
  captures hellos only, and HTTP is measured by hand in the lab;
- captures that disagree (a rollout in progress), or a point release that
  changes a pinned major, change nothing and are reported in an issue.

Changes go to one pull request, updated in place. Merging it runs the
`Release` workflow, which tags and publishes a release when every unreleased
commit is a preset update; otherwise the preset waits for the next release.
`Release` can also be run by hand from the Actions tab: it picks the
version from the commit subjects (`feat` raises the minor version, anything
else the patch), runs the tests, tags, and writes the release notes,
including a table of preset changes and the pins whose hello changed.
`testdata/presets-golden` holds the hello and HTTP stack of each pin, so a change to them,
from a capture or from code, fails the tests until the snapshot is updated
(`go test -run TestPresetsGolden -update-golden`), and the release notes
compare the snapshots of the two releases.

```
go run ./cmd/wiredin-fresh capture -browser chrome -exe google-chrome -out caps
go run ./cmd/wiredin-fresh update -browser chrome -captures caps
go run ./cmd/wiredin-release notes -from v0.4.0
```

## Keeping up with Go

```
go run ./cmd/wiredin-sync update go1.27.6   # merge Go's crypto/tls changes
go run ./cmd/wiredin-sync update -continue  # after resolving conflicts
go run ./cmd/wiredin-sync check             # mirror matches Go plus listed hunks
```

Go's own history is kept on the `go-upstream` branch, so updates are real
merges.
