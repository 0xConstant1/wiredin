// Package rand stands in for crypto/internal/rand, used only by a benchmark.
package rand

import "io"

// SetTestingReader replaces all of crypto's randomness inside the standard
// library; nothing outside it can, so a non-nil r panics.
func SetTestingReader(r io.Reader) {
	if r != nil {
		panic("crypto/internal/rand.SetTestingReader has no equivalent outside the standard library")
	}
}
