package routing

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func Test_Routing_VPNLocalGatewayIP(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		vpnInterface string
		makeRouting  func(ctrl *gomock.Controller) *Routing
		gateway      netip.Addr
		errMessage   string
	}{
		"link_not_found": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{}, errors.New("no such link"))
				return &Routing{netLinker: netLinker}
			},
			errMessage: "finding link tun0: no such link",
		},
		"route_listing_error": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return(nil, errors.New("netlink error"))
				return &Routing{netLinker: netLinker}
			},
			errMessage: "listing routes: netlink error",
		},
		// The kernel sends no destination for a default route, and the gateway
		// is not necessarily the first address of the local address /24.
		"openvpn_default_route": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{LinkIndex: 7, Gw: netip.MustParseAddr("10.36.12.1")},
					{
						LinkIndex: 7,
						Dst:       netip.MustParsePrefix("10.36.13.228/32"),
						Src:       netip.MustParseAddr("10.36.13.228"),
						Table:     unix.RT_TABLE_LOCAL,
					},
				}, nil)
				return &Routing{netLinker: netLinker}
			},
			gateway: netip.MustParseAddr("10.36.12.1"),
		},
		"openvpn_split_default_route": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{
						LinkIndex: 7,
						Dst:       netip.MustParsePrefix("0.0.0.0/1"),
						Gw:        netip.MustParseAddr("10.36.12.1"),
					},
					{
						LinkIndex: 7,
						Dst:       netip.MustParsePrefix("10.36.13.228/32"),
						Src:       netip.MustParseAddr("10.36.13.228"),
						Table:     unix.RT_TABLE_LOCAL,
					},
				}, nil)
				return &Routing{netLinker: netLinker}
			},
			gateway: netip.MustParseAddr("10.36.12.1"),
		},
		"wireguard": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{LinkIndex: 7}, // default route, without gateway
					{
						LinkIndex: 7,
						Dst:       netip.MustParsePrefix("10.36.13.228/32"),
						Src:       netip.MustParseAddr("10.36.13.228"),
						Table:     unix.RT_TABLE_LOCAL,
					},
				}, nil)
				return &Routing{netLinker: netLinker}
			},
			gateway: netip.MustParseAddr("10.36.13.1"),
		},
		"wireguard_ipv6_address": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{
						LinkIndex: 7,
						Dst:       netip.MustParsePrefix("fd00::2/128"),
						Src:       netip.MustParseAddr("fd00::2"),
						Table:     unix.RT_TABLE_LOCAL,
					},
				}, nil)
				return &Routing{netLinker: netLinker}
			},
			errMessage: "VPN local gateway IPv6 address not supported: fd00::2",
		},
		"ipv6_default_route_ignored": {
			vpnInterface: "tun0",
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").Return(netlink.Link{Index: 7}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{LinkIndex: 7, Gw: netip.MustParseAddr("fd00::1")},
					{
						LinkIndex: 7,
						Dst:       netip.MustParsePrefix("10.36.13.228/32"),
						Src:       netip.MustParseAddr("10.36.13.228"),
						Table:     unix.RT_TABLE_LOCAL,
					},
				}, nil)
				return &Routing{netLinker: netLinker}
			},
			gateway: netip.MustParseAddr("10.36.13.1"),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			routing := testCase.makeRouting(ctrl)

			gateway, err := routing.VPNLocalGatewayIP(testCase.vpnInterface)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			assert.Equal(t, testCase.gateway, gateway)
		})
	}
}
