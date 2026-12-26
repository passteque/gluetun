//go:build !linux

package natpmp

import (
	"errors"
	"syscall"
)

func bindToInterface(_ syscall.RawConn, _ string) (err error) {
	return errors.New("not supported on this platform")
}
