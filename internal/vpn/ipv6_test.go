package vpn

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Loop_tunnelIPv6DefaultRoute(t *testing.T) {
	t.Parallel()

	const tunnelIndex = uint32(8)

	testCases := map[string]struct {
		routes        []netlink.Route
		listErr       error
		expectedRoute netlink.Route
		found         bool
		errMessage    string
	}{
		"route_list_error": {
			listErr:    errors.New("dummy error"),
			errMessage: "listing IPv6 routes: dummy error",
		},
		"no_route": {},
		"other_link_route": {
			routes: []netlink.Route{{LinkIndex: tunnelIndex + 1}},
		},
		"prefixed_destination": {
			routes: []netlink.Route{{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("2001:db8::/32"),
			}},
		},
		"loopback_destination": {
			routes: []netlink.Route{{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("::1/128"),
			}},
		},
		"no_destination": {
			routes:        []netlink.Route{{LinkIndex: tunnelIndex}},
			expectedRoute: netlink.Route{LinkIndex: tunnelIndex},
			found:         true,
		},
		"all_zeros_destination": {
			routes: []netlink.Route{{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("::/0"),
			}},
			expectedRoute: netlink.Route{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("::/0"),
			},
			found: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			netLinker := NewMockNetLinker(ctrl)
			netLinker.EXPECT().RouteList(netlink.FamilyV6).
				Return(testCase.routes, testCase.listErr)
			loop := &Loop{netLinker: netLinker}

			route, found, err := loop.tunnelIPv6DefaultRoute(tunnelIndex)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			assert.Equal(t, testCase.found, found)
			assert.Equal(t, testCase.expectedRoute, route)
		})
	}
}
