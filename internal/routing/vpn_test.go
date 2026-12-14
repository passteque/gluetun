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

	testCases := map[string]struct {
		routes  []netlink.Route
		gateway netip.Addr
	}{
		// The kernel sends no destination for a default route, and the gateway
		// is not necessarily the first address of the local address /24.
		"openvpn_default_route": {
			routes: []netlink.Route{
				{LinkIndex: 7, Gw: netip.MustParseAddr("10.36.12.1")},
				{
					LinkIndex: 7,
					Dst:       netip.MustParsePrefix("10.36.13.228/32"),
					Src:       netip.MustParsePrefix("10.36.13.228/32"),
					Table:     tableLocal,
				},
			},
			gateway: netip.MustParseAddr("10.36.12.1"),
		},
		"openvpn_split_default_route": {
			routes: []netlink.Route{
				{
					LinkIndex: 7,
					Dst:       netip.MustParsePrefix("0.0.0.0/1"),
					Gw:        netip.MustParseAddr("10.36.12.1"),
				},
				{
					LinkIndex: 7,
					Dst:       netip.MustParsePrefix("10.36.13.228/32"),
					Src:       netip.MustParsePrefix("10.36.13.228/32"),
					Table:     tableLocal,
				},
			},
			gateway: netip.MustParseAddr("10.36.12.1"),
		},
		"wireguard": {
			routes: []netlink.Route{
				{LinkIndex: 7}, // default route, without gateway
				{
					LinkIndex: 7,
					Dst:       netip.MustParsePrefix("10.36.13.228/32"),
					Src:       netip.MustParsePrefix("10.36.13.228/32"),
					Table:     tableLocal,
				},
			},
			gateway: netip.MustParseAddr("10.36.13.1"),
		},
		"ipv6_default_route_ignored": {
			routes: []netlink.Route{
				{LinkIndex: 7, Gw: netip.MustParseAddr("fd00::1")},
				{
					LinkIndex: 7,
					Dst:       netip.MustParsePrefix("10.36.13.228/32"),
					Src:       netip.MustParsePrefix("10.36.13.228/32"),
					Table:     tableLocal,
				},
			},
			gateway: netip.MustParseAddr("10.36.13.1"),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			netLinker := NewMockNetLinker(ctrl)
			netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
			netLinker.EXPECT().RouteList(netlink.FamilyAll).Return(testCase.routes, nil)

			routing := New(netLinker, nil)
			gateway, err := routing.VPNLocalGatewayIP("tun0")

			require.NoError(t, err)
			assert.Equal(t, testCase.gateway, gateway)
		})
	}
}
