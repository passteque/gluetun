package iptables

import (
	"context"
	"os"
	"sync"
)

// rulesetLocker serializes the modifications of the netfilter ruleset, which is
// a resource shared by every process of the machine.
type rulesetLocker interface {
	// Lock waits until the ruleset is free to modify. The caller must call
	// [rulesetLocker.Unlock] once done.
	Lock(ctx context.Context) error
	Unlock()
}

// mutexLocker serializes the goroutines of a single [Config], and never fails.
type mutexLocker struct {
	mutex sync.Mutex
}

func (l *mutexLocker) Lock(_ context.Context) (err error) {
	l.mutex.Lock()
	return nil
}

func (l *mutexLocker) Unlock() {
	l.mutex.Unlock()
}

// fileLock serializes the goroutines of a single [Config] with a mutex, and the
// other processes modifying the same ruleset with an advisory lock on a shared
// file. Two [Config]s of the same process asking for the same file lock wait for
// each other too, since flock conflicts on separate opens of the same file.
//
// The kernel releases the advisory lock when the process holding it exits, so a
// crashing process cannot lock out the others.
type fileLock struct {
	mutex sync.Mutex
	file  *os.File
}

func newFileLock(path string) (l *fileLock, err error) {
	file, err := openFlockFile(path)
	if err != nil {
		return nil, err
	}

	return &fileLock{file: file}, nil
}

// Lock waits until the ruleset is free to modify. The wait polls until the lock
// is granted, and gives up after 30 seconds or when ctx is done. Nothing resets
// the wait: it ends as soon as the previous holder unlocks, which happens once it
// has finished a handful of iptables commands.
func (l *fileLock) Lock(ctx context.Context) error {
	l.mutex.Lock()

	err := flockExclusive(ctx, l.file)
	if err != nil {
		l.mutex.Unlock()
		return err
	}

	return nil
}

func (l *fileLock) Unlock() {
	// The descriptor is never closed, and the kernel releases the advisory lock
	// at exit, so unlocking can only fail if it was not held.
	_ = flockUnlock(l.file)
	l.mutex.Unlock()
}
