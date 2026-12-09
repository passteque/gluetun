package icmp

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"
)

var (
	ErrOpenNotPermitted                        = errors.New("socket open not permitted")
	ErrSendNotPermitted                        = errors.New("sending not permitted")
	errCommunicationAdministrativelyProhibited = errors.New("communication administratively prohibited")
	ErrMTUNotFound                             = errors.New("MTU not found")
	errTimeout                                 = errors.New("operation timed out")
)

func wrapConnErr(err error, timedCtx context.Context, pingTimeout time.Duration) error { //nolint:revive
	switch {
	case errors.Is(err, syscall.EPERM):
		err = fmt.Errorf("%w", ErrSendNotPermitted)
	case errors.Is(timedCtx.Err(), context.DeadlineExceeded):
		err = fmt.Errorf("%w: after %s", errTimeout, pingTimeout)
	case timedCtx.Err() != nil:
		err = timedCtx.Err()
	}
	return err
}
