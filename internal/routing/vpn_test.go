package routing

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"
)

func Test_Routing_VPNLocalGatewayIP(t *testing.T) {
	t.Parallel()

	const linkIndex = 7
	localAddress := netip.MustParsePrefix("10.36.13.228/32")
	// Local table route of the interface address, also present with OpenVPN.
	localRoute := netlink.Route{
		LinkIndex: linkIndex,
		Dst:       localAddress,
		Src:       localAddress,
		Table:     tableLocal,
	}

	testCases := map[string]struct {
		routes  []netlink.Route
		gateway netip.Addr
	}{
		// The kernel sends no destination for a default route, and the gateway
		// is not necessarily the first address of the local address /24.
		"openvpn_default_route": {
			routes: []netlink.Route{
				{LinkIndex: linkIndex, Gw: netip.MustParseAddr("10.36.12.1")},
				localRoute,
			},
			gateway: netip.MustParseAddr("10.36.12.1"),
		},
		"openvpn_split_default_route": {
			routes: []netlink.Route{
				{
					LinkIndex: linkIndex,
					Dst:       netip.MustParsePrefix("0.0.0.0/1"),
					Gw:        netip.MustParseAddr("10.36.12.1"),
				},
				localRoute,
			},
			gateway: netip.MustParseAddr("10.36.12.1"),
		},
		"wireguard": {
			routes: []netlink.Route{
				{LinkIndex: linkIndex}, // default route, without gateway
				localRoute,
			},
			gateway: netip.MustParseAddr("10.36.13.1"),
		},
		"ipv6_default_route_ignored": {
			routes: []netlink.Route{
				{LinkIndex: linkIndex, Gw: netip.MustParseAddr("fd00::1")},
				localRoute,
			},
			gateway: netip.MustParseAddr("10.36.13.1"),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			netLinker := NewMockNetLinker(ctrl)
			netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: linkIndex}, nil)
			netLinker.EXPECT().RouteList(netlink.FamilyAll).Return(testCase.routes, nil)

			routing := New(netLinker, nil)
			gateway, err := routing.VPNLocalGatewayIP("tun0")

			require.NoError(t, err)
			assert.Equal(t, testCase.gateway, gateway)
		})
	}
}
