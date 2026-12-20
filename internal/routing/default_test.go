package routing

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Routing_DefaultRoutes(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeRouting func(ctrl *gomock.Controller) *Routing
		routes      []DefaultRoute
		errMessage  string
	}{
		"route_listing_error": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return(nil, errors.New("netlink is down"))
				return &Routing{netLinker: netLinker}
			},
			errMessage: "listing routes: netlink is down",
		},
		"no_route_listed": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return(nil, nil)
				netLinker.EXPECT().LinkList().Return([]netlink.Link{{Index: 1, Name: "lo"}}, nil)
				return &Routing{netLinker: netLinker}
			},
			errMessage: "no default route: the container has no network connection " +
				"(interface(s) [lo] and no route outside of the local routing table); " +
				"check it is not on a none network, nor sharing the network namespace " +
				"of a container which does not have a network connection either",
		},
		// A container without any network connection, for example on a Docker none
		// network, only has the local routes the kernel maintains for the loopback
		// interface, which makes 4 routes in total.
		"loopback_only_container": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{LinkIndex: 1, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("127.0.0.0/8"), Table: tableLocal},
					{LinkIndex: 1, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("127.0.0.1/32"), Table: tableLocal},
					{LinkIndex: 1, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("127.255.255.255/32"), Table: tableLocal},
					{LinkIndex: 1, Family: netlink.FamilyV6, Dst: netip.MustParsePrefix("::1/128"), Table: tableLocal},
				}, nil)
				netLinker.EXPECT().LinkList().Return([]netlink.Link{{Index: 1, Name: "lo"}}, nil)
				return &Routing{netLinker: netLinker}
			},
			errMessage: "no default route: the container has no network connection " +
				"(interface(s) [lo] and no route outside of the local routing table); " +
				"check it is not on a none network, nor sharing the network namespace " +
				"of a container which does not have a network connection either",
		},
		// Interface names make the description more readable, but they are not worth
		// failing the description when the kernel cannot provide them.
		"loopback_only_container_and_link_listing_error": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{LinkIndex: 1, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("127.0.0.0/8"), Table: tableLocal},
				}, nil)
				netLinker.EXPECT().LinkList().Return(nil, errors.New("cannot list links"))
				return &Routing{netLinker: netLinker}
			},
			errMessage: "no default route: the container has no network connection " +
				"(interface(s) [] and no route outside of the local routing table); " +
				"check it is not on a none network, nor sharing the network namespace " +
				"of a container which does not have a network connection either",
		},
		// Routes of the routing tables other than main and local are listed with their
		// table number, which reveals a default route moved by policy routing.
		"default_route_in_another_routing_table": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{
						LinkIndex: 2, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"),
						Gw: netip.MustParseAddr("172.17.0.1"), Table: 100,
					},
					{
						LinkIndex: 2, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("172.17.0.0/16"),
						Table: tableMain,
					},
					{
						LinkIndex: 2, Family: netlink.FamilyV6, Dst: netip.MustParsePrefix("fe80::/64"),
						Table: tableMain,
					},
				}, nil)
				netLinker.EXPECT().LinkList().Return([]netlink.Link{
					{Index: 1, Name: "lo"},
					{Index: 2, Name: "eth0"},
				}, nil)
				return &Routing{netLinker: netLinker}
			},
			errMessage: "no default route in the main routing table: 3 route(s) listed: " +
				"[default via 172.17.0.1 dev eth0 table 100; 172.17.0.0/16 dev eth0; fe80::/64 dev eth0]",
		},
		"link_by_index_error": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{
						LinkIndex: 9, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"),
						Gw: netip.MustParseAddr("192.168.1.1"), Table: tableMain,
					},
				}, nil)
				netLinker.EXPECT().LinkByIndex(uint32(9)).Return(netlink.Link{}, errors.New("no link with index 9"))
				return &Routing{netLinker: netLinker}
			},
			errMessage: "obtaining link by index: for default route at index 9: no link with index 9",
		},
		"default_routes_found": {
			makeRouting: func(ctrl *gomock.Controller) *Routing {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().RouteList(netlink.FamilyAll).Return([]netlink.Route{
					{
						LinkIndex: 1, Family: netlink.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"),
						Gw: netip.MustParseAddr("127.0.0.1"), Table: tableMain,
					},
					{
						LinkIndex: 1, Family: netlink.FamilyV6, Dst: netip.MustParsePrefix("::/0"),
						Gw: netip.MustParseAddr("::1"), Table: tableMain,
					},
				}, nil)
				netLinker.EXPECT().LinkByIndex(uint32(1)).
					Return(netlink.Link{Index: 1, Name: "lo"}, nil).
					Times(2)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("default route found: interface lo, gateway 127.0.0.1, assigned IP 127.0.0.1 and family v4")
				logger.EXPECT().Info("default route found: interface lo, gateway ::1, assigned IP ::1 and family v6")
				return &Routing{netLinker: netLinker, logger: logger}
			},
			routes: []DefaultRoute{
				{
					NetInterface: "lo",
					Gateway:      netip.MustParseAddr("127.0.0.1"),
					AssignedIP:   netip.MustParseAddr("127.0.0.1"),
					Family:       netlink.FamilyV4,
				},
				{
					NetInterface: "lo",
					Gateway:      netip.MustParseAddr("::1"),
					AssignedIP:   netip.MustParseAddr("::1"),
					Family:       netlink.FamilyV6,
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			routing := testCase.makeRouting(ctrl)

			defaultRoutes, err := routing.DefaultRoutes()

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.routes, defaultRoutes)
		})
	}
}
