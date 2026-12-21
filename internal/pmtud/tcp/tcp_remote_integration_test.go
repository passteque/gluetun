//go:build linux && integration

package tcp

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/firewall/firewalltest"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/pmtud/constants"
	"github.com/qdm12/gluetun/internal/pmtud/ip"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"
)

// Test_runTest_remote probes runTest against public servers of the Internet, hence
// the integration build tag: a single packet dropped by the path makes it fail,
// which is no fault of the code under test.
func Test_runTest_remote(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutRawNetworking(t)

	noopLogger := &noopLogger{}

	netlinker := netlink.New(noopLogger)
	defaultMTU, err := findDefaultRouteMTU(netlinker)
	require.NoError(t, err, "finding default route MTU")

	ctx, cancel := context.WithCancel(t.Context())

	familyToFD, stop, err := startRawSockets([]int{constants.AF_INET, constants.AF_INET6})
	require.NoError(t, err)

	tracker := newTracker(familyToFD)
	trackerCh := make(chan error)
	go func() {
		trackerCh <- tracker.listen(ctx)
	}()

	// Our local ethernet MTU could be 1500, and the server could advertise
	// an MSS of 1400, but the real link to the server could have an MTU of 1300,
	// so we need to adjust our test so it passes. We are not actually path MTU
	// discovering here, just testing that we can receive the expected TCP packets
	// for a given MTU.
	const mtuSafetyBuffer = 200

	t.Cleanup(func() {
		stop()
		cancel() // stop listening
		err = <-trackerCh
		require.NoError(t, err)
	})

	testCases := map[string]struct {
		timeout time.Duration
		server  netip.AddrPort
		mtu     uint32
		success bool
	}{
		"remote_not_listening": {
			timeout: 50 * time.Millisecond,
			server:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, 1, 1}), 12345),
			mtu:     defaultMTU - mtuSafetyBuffer,
		},
		"1.1.1.1:443": {
			timeout: 5 * time.Second,
			server:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, 1, 1}), 443),
			mtu:     defaultMTU - mtuSafetyBuffer,
			success: true,
		},
		"1.1.1.1:80": {
			timeout: 5 * time.Second,
			server:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, 1, 1}), 80),
			mtu:     defaultMTU - mtuSafetyBuffer,
			success: true,
		},
		"8.8.8.8:443": {
			timeout: 5 * time.Second,
			server:  netip.AddrPortFrom(netip.AddrFrom4([4]byte{8, 8, 8, 8}), 443),
			mtu:     defaultMTU - mtuSafetyBuffer,
			success: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			dst := testCase.server
			fd := familyToFD[ip.GetFamily(dst)]

			fw := firewalltest.New(t)
			logger := NewMockLogger(ctrl)

			ctx, cancel := context.WithTimeout(t.Context(), testCase.timeout)
			defer cancel()

			// The ACK carrying the MTU-test payload can be dropped by the path or by
			// the server, which then retransmits its SYN-ACK and the probe reports
			// [errPacketLost]. Retry up to 3 consecutive attempts, waiting a fixed
			// 100ms between them, far below the 5s of each attempt. Every attempt
			// reserves a fresh source port, and the count is never reset: any outcome
			// other than a lost packet ends the loop and is asserted as it is.
			const (
				maxAttempts = 3
				retryDelay  = 100 * time.Millisecond
			)
			var err error
			for attempt := 1; ; attempt++ {
				err = runTest(ctx, dst, testCase.mtu, excludeMark,
					fd, tracker, fw, logger)
				if !errors.Is(err, errPacketLost) || attempt == maxAttempts {
					break
				}
				timer := time.NewTimer(retryDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}

			if testCase.success {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
