package iptables

import (
	"context"
	"errors"
)

var ErrKernelModuleMissing = errors.New("kernel module is missing for this operation")

type Config struct {
	runner CmdRunner
	logger Logger

	// Fixed state
	ipTables    string
	ip6Tables   string
	rulesetLock rulesetLocker
}

// New creates a new iptables configuration and returns an error if no iptables
// variant is supported. The ruleset is serialized against the goroutines of the
// current process; lockFilePath, when not empty, is the path of an advisory file
// lock shared with the other processes modifying the same ruleset, for example
// the test binaries of separate packages running in parallel on a shared host.
func New(ctx context.Context, runner CmdRunner, logger Logger,
	lockFilePath string,
) (*Config, error) {
	iptables, err := checkIptablesSupport(ctx, runner, "iptables", "iptables-nft", "iptables-legacy")
	if err != nil {
		return nil, err
	}

	ip6tables, err := findIP6tablesSupported(ctx, runner)
	if err != nil {
		return nil, err
	}

	var rulesetLock rulesetLocker = &mutexLocker{}
	if lockFilePath != "" {
		rulesetLock, err = newFileLock(lockFilePath)
		if err != nil {
			return nil, err
		}
	}

	return &Config{
		runner:      runner,
		logger:      logger,
		ipTables:    iptables,
		ip6Tables:   ip6tables,
		rulesetLock: rulesetLock,
	}, nil
}
