package wireguard

import (
	"errors"
	"math"
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/cleanup"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_addRoute(t *testing.T) {
	t.Parallel()

	const linkIndex = 88

	ipPrefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 2, 3, 4}), 32)

	const firewallMark = 51820

	errDummy := errors.New("dummy")

	testCases := map[string]struct {
		dst           netip.Prefix
		expectedRoute netlink.Route
		routeErr      error
		err           error
	}{
		"success": {
			dst: ipPrefix,
			expectedRoute: netlink.Route{
				LinkIndex: linkIndex,
				Dst:       ipPrefix,
				Family:    netlink.FamilyV4,
				Table:     firewallMark,
				Type:      netlink.RouteTypeUnicast,
				Scope:     netlink.ScopeUniverse,
				Proto:     netlink.ProtoStatic,
			},
		},
		"route replace error": {
			dst: ipPrefix,
			expectedRoute: netlink.Route{
				LinkIndex: linkIndex,
				Dst:       ipPrefix,
				Family:    netlink.FamilyV4,
				Table:     firewallMark,
				Type:      netlink.RouteTypeUnicast,
				Scope:     netlink.ScopeUniverse,
				Proto:     netlink.ProtoStatic,
			},
			routeErr: errDummy,
			err:      errors.New("replacing route for link with index 88, destination 1.2.3.4/32 and table 51820: dummy"), //nolint:lll
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			netLinker := NewMockNetLinker(ctrl)
			netLinker.EXPECT().
				RouteReplace(testCase.expectedRoute).
				Return(testCase.routeErr)

			err := addRoute(linkIndex, testCase.dst, firewallMark, netLinker)

			if testCase.err != nil {
				require.Error(t, err)
				assert.Equal(t, testCase.err.Error(), err.Error())
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func Test_addUnreachableRoutes(t *testing.T) {
	t.Parallel()

	errDummy := errors.New("dummy")

	testCases := map[string]struct {
		destinations        []netip.Prefix
		setTestExpectations func(netLinker *MockNetLinker, logger *MockLogger)
		cleanupsCount       int
		errMessage          string
	}{
		"no_destination": {},
		"ipv4_and_ipv6": {
			destinations: []netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
			},
			setTestExpectations: func(netLinker *MockNetLinker, logger *MockLogger) {
				route4 := netlink.Route{
					Dst:      netip.MustParsePrefix("0.0.0.0/0"),
					Priority: math.MaxInt32,
					Family:   netlink.FamilyV4,
					Table:    51820,
					Type:     netlink.RouteTypeUnreachable,
					Scope:    netlink.ScopeNowhere,
					Proto:    netlink.ProtoStatic,
				}
				netLinker.EXPECT().RouteReplace(route4).Return(nil)
				logger.EXPECT().Debug("removing unreachable route...")
				netLinker.EXPECT().RouteDel(route4).Return(nil)

				route6 := netlink.Route{
					Dst:      netip.MustParsePrefix("::/0"),
					Priority: math.MaxInt32,
					Family:   netlink.FamilyV6,
					Table:    51820,
					Type:     netlink.RouteTypeUnreachable,
					Scope:    netlink.ScopeNowhere,
					Proto:    netlink.ProtoStatic,
				}
				netLinker.EXPECT().RouteReplace(route6).Return(nil)
				logger.EXPECT().Debug("removing unreachable route...")
				netLinker.EXPECT().RouteDel(route6).Return(nil)
			},
			cleanupsCount: 2,
		},
		"ipv6_default_route_keeps_kernel_null_entry": {
			destinations: []netip.Prefix{netip.MustParsePrefix("::/0")},
			setTestExpectations: func(netLinker *MockNetLinker, logger *MockLogger) {
				route := netlink.Route{
					Dst: netip.MustParsePrefix("::/0"),
					// The root of each IPv6 routing table holds the null entry of the kernel,
					// which has the priority math.MaxUint32. Before Linux 4.15, replacing ::/0
					// with this same priority replaces and frees the null entry, and removing the
					// route then panics the host kernel.
					// See https://github.com/passteque/gluetun/issues/3659
					Priority: math.MaxInt32,
					Family:   netlink.FamilyV6,
					Table:    51820,
					Type:     netlink.RouteTypeUnreachable,
					Scope:    netlink.ScopeNowhere,
					Proto:    netlink.ProtoStatic,
				}
				gomock.InOrder(
					netLinker.EXPECT().RouteReplace(route).Return(nil),
					logger.EXPECT().Debug("removing unreachable route..."),
					netLinker.EXPECT().RouteDel(route).Return(nil),
				)
			},
			cleanupsCount: 1,
		},
		"duplicate_destinations": {
			destinations: []netip.Prefix{
				netip.MustParsePrefix("fd00::1/64"), netip.MustParsePrefix("fd00::2/64"),
			},
			setTestExpectations: func(netLinker *MockNetLinker, logger *MockLogger) {
				route := netlink.Route{
					Dst:      netip.MustParsePrefix("fd00::/64"),
					Priority: math.MaxInt32,
					Family:   netlink.FamilyV6,
					Table:    51820,
					Type:     netlink.RouteTypeUnreachable,
					Scope:    netlink.ScopeNowhere,
					Proto:    netlink.ProtoStatic,
				}
				netLinker.EXPECT().RouteReplace(route).Return(nil)
				logger.EXPECT().Debug("removing unreachable route...")
				netLinker.EXPECT().RouteDel(route).Return(nil)
			},
			cleanupsCount: 1,
		},
		"route_replace_error": {
			destinations: []netip.Prefix{netip.MustParsePrefix("1.2.3.4/32")},
			setTestExpectations: func(netLinker *MockNetLinker, _ *MockLogger) {
				netLinker.EXPECT().RouteReplace(netlink.Route{
					Dst:      netip.MustParsePrefix("1.2.3.4/32"),
					Priority: math.MaxInt32,
					Family:   netlink.FamilyV4,
					Table:    51820,
					Type:     netlink.RouteTypeUnreachable,
					Scope:    netlink.ScopeNowhere,
					Proto:    netlink.ProtoStatic,
				}).Return(errDummy)
			},
			errMessage: "replacing unreachable route for destination 1.2.3.4/32: dummy",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			netLinker := NewMockNetLinker(ctrl)
			logger := NewMockLogger(ctrl)
			if testCase.setTestExpectations != nil {
				testCase.setTestExpectations(netLinker, logger)
			}

			var cleanups cleanup.Cleanups
			err := addUnreachableRoutes(testCase.destinations, 51820, netLinker, &cleanups)
			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}

			assert.Len(t, cleanups, testCase.cleanupsCount)
			cleanups.Cleanup(logger)
		})
	}
}
