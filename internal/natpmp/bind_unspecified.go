//go:build !linux

package natpmp

import "syscall"

func bindToInterface(string) func(network, address string, connection syscall.RawConn) error {
	return nil
}
