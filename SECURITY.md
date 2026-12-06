# Security Policy

## Supported Versions

Only the latest release gets security fixes. Fixes to Go's `crypto/tls` reach
wiredin through `wiredin-sync`, in a release that follows Go's.

## Reporting a Vulnerability

Please report vulnerabilities privately through
[GitHub's security advisories](https://github.com/0xConstant1/wiredin/security/advisories/new),
not in a public issue.

A vulnerability in Go's own `crypto/tls` code (the files in `internal/gotls`
without a `u_` prefix) belongs to the Go team: report it as described in
[Go's security policy](https://go.dev/doc/security/policy).
