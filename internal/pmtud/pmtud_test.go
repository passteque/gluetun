package pmtud

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/pmtud/icmp"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_discoverICMPMTU(t *testing.T) {
	t.Parallel()

	const physicalLinkMTU uint32 = 1500

	testCases := map[string]struct {
		icmpAddrs      []netip.Addr
		makeLogger     func(ctrl *gomock.Controller) *MockLogger
		makeDiscoverer func(ctrl *gomock.Controller, ctx context.Context,
			tryTimeout time.Duration, logger Logger) *MockicmpDiscoverer
		// expMTU and expOK are the returned values, and expErrContains part of the
		// returned error, left empty when no error is expected.
		expMTU         uint32
		expOK          bool
		expErrContains string
	}{
		"success_stops_at_the_first_address": {
			icmpAddrs: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("8.8.8.8"),
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ICMP path MTU discovery against %s found maximum valid MTU %d",
					netip.MustParseAddr("1.1.1.1"), uint32(1400))
				return logger
			},
			makeDiscoverer: func(ctrl *gomock.Controller, ctx context.Context,
				tryTimeout time.Duration, logger Logger,
			) *MockicmpDiscoverer {
				discoverer := NewMockicmpDiscoverer(ctrl)
				// The second address has no expectation, since a successful discovery
				// must stop the loop.
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("1.1.1.1"),
					physicalLinkMTU, tryTimeout, logger).Return(uint32(1400), nil)
				return discoverer
			},
			expMTU: 1400,
			expOK:  true,
		},
		"MTU_not_found_retries_the_next_address": {
			icmpAddrs: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("8.8.8.8"),
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ICMP path MTU discovery against %s failed: %s",
					netip.MustParseAddr("1.1.1.1"),
					newErrorMessageMatcher("MTU not found: ICMP might be blocked"))
				logger.EXPECT().Debugf("ICMP path MTU discovery against %s found maximum valid MTU %d",
					netip.MustParseAddr("8.8.8.8"), uint32(1450))
				return logger
			},
			makeDiscoverer: func(ctrl *gomock.Controller, ctx context.Context,
				tryTimeout time.Duration, logger Logger,
			) *MockicmpDiscoverer {
				discoverer := NewMockicmpDiscoverer(ctrl)
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("1.1.1.1"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("%w: ICMP might be blocked", icmp.ErrMTUNotFound))
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("8.8.8.8"),
					physicalLinkMTU, tryTimeout, logger).Return(uint32(1450), nil)
				return discoverer
			},
			expMTU: 1450,
			expOK:  true,
		},
		"all_addresses_without_MTU_found_gives_up_quietly": {
			icmpAddrs: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("8.8.8.8"),
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ICMP path MTU discovery against %s failed: %s",
					netip.MustParseAddr("1.1.1.1"),
					newErrorMessageMatcher("MTU not found: ICMP might be blocked"))
				logger.EXPECT().Debugf("ICMP path MTU discovery against %s failed: %s",
					netip.MustParseAddr("8.8.8.8"),
					newErrorMessageMatcher("MTU not found: ICMP might be blocked"))
				return logger
			},
			makeDiscoverer: func(ctrl *gomock.Controller, ctx context.Context,
				tryTimeout time.Duration, logger Logger,
			) *MockicmpDiscoverer {
				discoverer := NewMockicmpDiscoverer(ctrl)
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("1.1.1.1"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("%w: ICMP might be blocked", icmp.ErrMTUNotFound))
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("8.8.8.8"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("%w: ICMP might be blocked", icmp.ErrMTUNotFound))
				return discoverer
			},
			expMTU: physicalLinkMTU,
		},
		"socket_open_refused_skips_the_other_addresses": {
			icmpAddrs: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("8.8.8.8"),
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Infof("%s; skipping ICMP path MTU discovery for all addresses",
					newErrorMessageMatcher("listening for ICMP packets: socket open not permitted: "+
						"you can try adding NET_RAW capability to resolve this"))
				return logger
			},
			makeDiscoverer: func(ctrl *gomock.Controller, ctx context.Context,
				tryTimeout time.Duration, logger Logger,
			) *MockicmpDiscoverer {
				discoverer := NewMockicmpDiscoverer(ctrl)
				// The second address has no expectation, since the raw socket cannot
				// be opened for it either.
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("1.1.1.1"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("listening for ICMP packets: %w: "+
						"you can try adding NET_RAW capability to resolve this",
						icmp.ErrOpenNotPermitted))
				return discoverer
			},
			expMTU: physicalLinkMTU,
		},
		"send_refused_warns_and_retries_the_next_address": {
			icmpAddrs: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("8.8.8.8"),
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Warnf("ICMP path MTU discovery against %s failed: %s",
					netip.MustParseAddr("1.1.1.1"),
					newErrorMessageMatcher("writing ICMP message: sending not permitted"))
				logger.EXPECT().Warnf("ICMP path MTU discovery against %s failed: %s",
					netip.MustParseAddr("8.8.8.8"),
					newErrorMessageMatcher("writing ICMP message: sending not permitted"))
				return logger
			},
			makeDiscoverer: func(ctrl *gomock.Controller, ctx context.Context,
				tryTimeout time.Duration, logger Logger,
			) *MockicmpDiscoverer {
				discoverer := NewMockicmpDiscoverer(ctrl)
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("1.1.1.1"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("writing ICMP message: %w",
						icmp.ErrSendNotPermitted))
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("8.8.8.8"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("writing ICMP message: %w",
						icmp.ErrSendNotPermitted))
				return discoverer
			},
			expMTU: physicalLinkMTU,
		},
		"unexpected_error_aborts_the_discovery": {
			icmpAddrs: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("8.8.8.8"),
			},
			makeDiscoverer: func(ctrl *gomock.Controller, ctx context.Context,
				tryTimeout time.Duration, logger Logger,
			) *MockicmpDiscoverer {
				discoverer := NewMockicmpDiscoverer(ctrl)
				discoverer.EXPECT().PathMTUDiscover(ctx, netip.MustParseAddr("1.1.1.1"),
					physicalLinkMTU, tryTimeout, logger).
					Return(uint32(0), fmt.Errorf("finding IPv4 next hop MTU: %w",
						errors.New("getting ICMP socket: no such file or directory")))
				return discoverer
			},
			expMTU: physicalLinkMTU,
			expErrContains: "ICMP path MTU discovery: finding IPv4 next hop MTU: " +
				"getting ICMP socket: no such file or directory",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			ctx := t.Context()
			const tryTimeout = time.Hour

			var logger *MockLogger
			if testCase.makeLogger != nil {
				logger = testCase.makeLogger(ctrl)
			}
			discoverer := testCase.makeDiscoverer(ctrl, ctx, tryTimeout, logger)

			mtu, ok, err := discoverICMPMTU(ctx, discoverer, testCase.icmpAddrs,
				physicalLinkMTU, tryTimeout, logger)

			assert.Equal(t, testCase.expMTU, mtu)
			assert.Equal(t, testCase.expOK, ok)
			if testCase.expErrContains == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.expErrContains)
			}
		})
	}
}

// newErrorMessageMatcher matches an error with the wanted message. The ICMP
// discovery errors are only logged, so a test case spells out the message it
// expects instead of sharing the error instance with the scripted result.
func newErrorMessageMatcher(wanted string) gomock.Matcher {
	return gomock.Cond(func(argument any) bool {
		err, ok := argument.(error)
		return ok && err.Error() == wanted
	})
}
