# wiredin

A fork of Go's `crypto/tls` for clients that must look and behave like other
TLS stacks: Chrome, Firefox, OkHttp/JSSE, .NET, OpenSSL and so on.

Go's `crypto/tls` is mirrored unmodified in `internal/gotls`, synced from Go's
releases by `cmd/wiredin-sync`, which keeps Go's commit history on the
`go-upstream` branch. Our code lives beside it in `u_*.go` files; the few
edits Go's files need are marked `// [wiredin]`, listed in `upstream/hunks.txt`
and checked by `wiredin-sync check`.

`conformance/` captures what real clients do on the wire and checks the
profiles against them.
