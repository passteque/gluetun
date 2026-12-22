//go:build linux && integration

// The test of this file is part of the integration build, even though it does
// not need the network of a VPN tunnel, because it sends its probes to public
// resolvers of the Internet: 1.1.1.1, 8.8.8.8 and Quad6. It is the sibling of
// Test_runTest_remote, which the same reasoning moved out of the unit tests.
// The unit tests of the package run in a private network namespace, where no
// route reaches these addresses, and where the test would only skip.

package tcp

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/firewall/firewalltest"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/pmtud/constants"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_findHighestMSSDestination(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutRawNetworking(t)

	netlinker := netlink.New(&noopLogger{})
	defaultMTU, err := findDefaultRouteMTU(netlinker)
	require.NoError(t, err, "finding default route MTU")

	ctx, cancel := context.WithCancel(t.Context())

	families := []int{constants.AF_INET, constants.AF_INET6}
	familyToFD, stop, err := startRawSockets(families)
	require.NoError(t, err)

	tracker := newTracker(familyToFD)
	trackerCh := make(chan error)
	go func() {
		trackerCh <- tracker.listen(ctx)
	}()

	t.Cleanup(func() {
		stop()
		cancel() // stop listening
		err = <-trackerCh
		require.NoError(t, err)
	})

	dsts := []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, 1, 1}), 443),
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{8, 8, 8, 8}), 443),
		netip.AddrPortFrom(netip.MustParseAddr("2606:4700:4700::1111"), 443),
		netip.AddrPortFrom(netip.MustParseAddr("2001:4860:4860::8888"), 443),
	}
	const timeout = time.Second
	fw := firewalltest.New(t)
	logger := &noopLogger{}

	dst, mss, err := findHighestMSSDestination(t.Context(), familyToFD, dsts,
		excludeMark, defaultMTU, timeout, tracker, fw, logger)
	require.NoError(t, err, "finding highest MSS destination")
	assert.Contains(t, dsts, dst, "destination should be in the provided list")
	assert.Greater(t, mss, uint32(1000), "MSS should be greater than 1000")
	assert.LessOrEqual(t, mss, constants.MaxEthernetFrameSize,
		"MSS should be less than or equal to the maximum Ethernet frame size	")
}
