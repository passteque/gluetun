//go:build unix

package iptables

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// flockHeld reports whether the advisory lock of the file can be taken, which
// is only possible when nobody else holds it. A separate descriptor is used,
// since the same descriptor always succeeds.
func flockHeld(t *testing.T, path string) (held bool) {
	t.Helper()

	file, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() {
		err := file.Close()
		assert.NoError(t, err, "closing the file used to probe the advisory lock")
	}()

	err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true
	}
	assert.NoError(t, err, "probing the advisory lock")
	return false
}

func Test_mutexLocker_Lock(t *testing.T) {
	t.Parallel()

	lock := new(mutexLocker)

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	// The mutex cannot be waited on with a context, so a canceled context does
	// not stop it: taking the lock twice in a row would deadlock.
	require.NoError(t, lock.Lock(t.Context()))
	lock.Unlock()

	require.NoError(t, lock.Lock(canceledCtx))
	lock.Unlock()
}

func Test_newFileLock(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		missingDir  bool
		expectedErr string
	}{
		"success": {},
		"non_existing_directory": {
			missingDir:  true,
			expectedErr: "opening flock file",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "chain.lock")
			if testCase.missingDir {
				path = filepath.Join(path, "missing", "chain.lock")
			}

			lock, err := newFileLock(path)
			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
				assert.ErrorContains(t, err, path)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, path, lock.file.Name())
			assert.False(t, flockHeld(t, path),
				"creating a file lock must not lock the ruleset")
		})
	}
}

func Test_fileLock_Lock(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		heldByOther   bool
		cancelContext bool
		expectedErr   string
	}{
		"success": {},
		"held_by_another_config_with_canceled_context": {
			heldByOther:   true,
			cancelContext: true,
			expectedErr:   "flocking",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "chain.lock")
			lock, err := newFileLock(path)
			require.NoError(t, err)

			ctx := t.Context()
			if testCase.cancelContext {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			var otherFile *os.File
			if testCase.heldByOther {
				// A second open of the same file stands for another [Config], or
				// for another process: flock conflicts between two descriptors of
				// the same file, whether they belong to the same process or not.
				otherFile, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
				require.NoError(t, err)
				err = unix.Flock(int(otherFile.Fd()), unix.LOCK_EX|unix.LOCK_NB)
				require.NoError(t, err, "simulating another config holding the lock")
				defer func() {
					err := otherFile.Close()
					assert.NoError(t, err, "closing the file of the simulated config")
				}()
			}

			err = lock.Lock(ctx)
			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
				assert.ErrorContains(t, err, path)
				if testCase.cancelContext {
					assert.ErrorIs(t, err, context.Canceled)
				}
				// The failed Lock must have released the mutex of the process,
				// otherwise the next Lock would never be reached.
				require.NoError(t, unix.Flock(int(otherFile.Fd()), unix.LOCK_UN))
				err = lock.Lock(t.Context())
				require.NoError(t, err)
				lock.Unlock()
				return
			}

			require.NoError(t, err)
			assert.True(t, flockHeld(t, path),
				"the advisory lock must be held while the ruleset is locked")
			lock.Unlock()
			assert.False(t, flockHeld(t, path),
				"the advisory lock must be released once unlocked")
		})
	}
}
