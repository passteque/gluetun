// Package firewalltest provides the firewall configuration shared by the tests
// which change the rules of the host, with iptables or nft.
//
// Deleting a rule is two iptables commands: listing the chain to find the line
// number of the rule, then deleting that line number. Nothing makes the pair
// atomic, so a second modifier listing and deleting concurrently makes the first
// one delete a stale line number, either with the iptables error "Index of
// deletion too big", or silently by deleting the rule of the other one.
//
// The tests of a package run in parallel and all of them act on the same chain
// of the host, so they share a single [firewall.Config], which serializes every
// modification it makes. Test binaries are separate processes, and no mutex can
// span them, so the shared configuration asks for an advisory file lock, used by
// every test binary using this package. Production code asks for no file lock,
// keeps the in-process lock alone, and creates no file.
package firewalltest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/qdm12/gluetun/internal/command"
	"github.com/qdm12/gluetun/internal/firewall"
	"github.com/qdm12/gluetun/internal/firewall/iptables"
	"github.com/qdm12/gluetun/internal/routing"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/require"
)

//nolint:gochecknoglobals // shared by the tests calling New
var shared = sync.OnceValues(newSharedConfig)

func newSharedConfig() (config *firewall.Config, err error) {
	// The advisory lock file is shared by the test binaries modifying the ruleset
	// of the host, since they are separate processes.
	const lockFilePath = "/tmp/gluetun-iptables.lock"

	// The context is only used to look for the supported iptables variants, and
	// not by the iptables commands run afterwards by the other tests.
	discarded := log.New(log.SetWriters(io.Discard))

	var (
		netlinker     firewall.Netlinker
		defaultRoutes []routing.DefaultRoute
		localNetworks []routing.LocalNetwork
	)
	// The tests of the packages using this helper change iptables rules, and are
	// not written for another implementation.
	const implementation = "iptables"
	config, err = firewall.NewConfig(context.Background(), implementation, discarded, discarded,
		command.New(), netlinker, defaultRoutes, localNetworks, lockFilePath)
	if err != nil {
		return nil, fmt.Errorf("creating the shared firewall configuration: %w", err)
	}

	return config, nil
}

// New returns the firewall configuration shared by the tests calling it, and
// creates it on the first call. It is silent, since a test wanting to follow the
// iptables commands has its own logger. The calling test is skipped if iptables
// is not supported, for example outside of Linux or without the CAP_NET_ADMIN
// capability.
func New(t *testing.T) (config *firewall.Config) {
	t.Helper()

	sharedConfig, err := shared()
	if errors.Is(err, iptables.ErrNotSupported) {
		t.Skip("skipping test: no iptables variant supported")
	}
	require.NoError(t, err, "sharing the firewall configuration between tests")
	return sharedConfig
}
