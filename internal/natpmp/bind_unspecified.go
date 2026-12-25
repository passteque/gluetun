//go:build !linux

package natpmp

import (
	"errors"
	"syscall"
)

func bindToInterface(_ syscall.RawConn, interfaceName string) (err error) {
	// As on Linux, an empty interface name does not bind the socket.
	if interfaceName == "" {
		return nil
	}
	return errors.New("not supported on this platform")
}
