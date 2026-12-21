//go:build !unix

package iptables

import (
	"context"
	"errors"
	"os"
)

var errFlockUnsupported = errors.New("the advisory file lock is not supported on this platform")

func openFlockFile(path string) (*os.File, error) {
	return nil, errFlockUnsupported
}

func flockExclusive(ctx context.Context, file *os.File) error {
	return errFlockUnsupported
}

func flockUnlock(file *os.File) error {
	return errFlockUnsupported
}
