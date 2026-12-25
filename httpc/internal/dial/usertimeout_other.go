//go:build !linux

package dial

import (
	"syscall"
	"time"
)

// userTimeout returns nil: only Linux has TCP_USER_TIMEOUT.
func userTimeout(time.Duration) func(network, address string, c syscall.RawConn) error {
	return nil
}
