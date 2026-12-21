//go:build unix

package iptables

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// openFlockFile opens the file used for the advisory lock, creating it if
// missing. It never reads nor writes it, only locks it, and does not truncate
// it so that a symbolic link placed at the path cannot be written through.
func openFlockFile(path string) (file *os.File, err error) {
	// Permissive because the file holds no data, only a lock.
	const fileMode os.FileMode = 0o644

	file, err = os.OpenFile(path, os.O_CREATE|os.O_RDWR, fileMode)
	if err != nil {
		return nil, fmt.Errorf("opening flock file %s: %w", path, err)
	}

	return file, nil
}

// flockExclusive takes the exclusive advisory lock on file, waiting until it is
// available, ctx is canceled, or the maximum wait has elapsed.
func flockExclusive(ctx context.Context, file *os.File) error {
	// The lock is held for the duration of a single iptables command, so the
	// wait is short in practice.
	const retryInterval = 50 * time.Millisecond
	// Maximum wait, guarding against a process dying while holding the lock and
	// the kernel never reclaiming it.
	const maxWait = 30 * time.Second

	giveUpTimer := time.NewTimer(maxWait)
	defer giveUpTimer.Stop()

	retryTicker := time.NewTicker(retryInterval)
	defer retryTicker.Stop()

	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, unix.EWOULDBLOCK):
			return fmt.Errorf("flocking %s: %w", file.Name(), err)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("flocking %s: %w", file.Name(), ctx.Err())
		case <-giveUpTimer.C:
			return fmt.Errorf("timed out after %s waiting for another process"+
				" holding the lock on %s", maxWait, file.Name())
		case <-retryTicker.C:
		}
	}
}

// flockUnlock releases the advisory lock held on file.
func flockUnlock(file *os.File) error {
	err := unix.Flock(int(file.Fd()), unix.LOCK_UN)
	if err != nil {
		return fmt.Errorf("unflocking %s: %w", file.Name(), err)
	}

	return nil
}
