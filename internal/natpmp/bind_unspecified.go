//go:build !linux

package natpmp

import (
	"errors"
	"fmt"
	"syscall"
)

func bindToInterface(syscall.RawConn, string) error {
	return fmt.Errorf("%w: %w", errInterfaceBind, errors.ErrUnsupported)
}
