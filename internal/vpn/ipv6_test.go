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

	testCases := map[string]struct {
		tunnelInterface string
		mockNetLinker   func(ctrl *gomock.Controller) *MockNetLinker
		expectedRoute   netlink.Route
		found           bool
		errMessage      string
	}{
		"link_by_name_error": {
			tunnelInterface: "tun0",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun0").
					Return(netlink.Link{}, errors.New("dummy error"))
				return netLinker
			},
			errMessage: "getting the link by name tun0: dummy error",
		},
		"route_list_error": {
			tunnelInterface: "tun1",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun1").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return(nil, errors.New("dummy error"))
				return netLinker
			},
			errMessage: "listing IPv6 routes: dummy error",
		},
		"no_route": {
			tunnelInterface: "tun2",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun2").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return([]netlink.Route{}, nil)
				return netLinker
			},
		},
		"other_link_route": {
			tunnelInterface: "tun3",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun3").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return([]netlink.Route{{LinkIndex: 9}}, nil)
				return netLinker
			},
		},
		"prefixed_destination": {
			tunnelInterface: "tun4",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun4").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return([]netlink.Route{{
						LinkIndex: 8,
						Dst:       netip.MustParsePrefix("2001:db8::/32"),
					}}, nil)
				return netLinker
			},
		},
		"loopback_destination": {
			tunnelInterface: "tun5",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun5").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return([]netlink.Route{{
						LinkIndex: 8,
						Dst:       netip.MustParsePrefix("::1/128"),
					}}, nil)
				return netLinker
			},
		},
		"no_destination": {
			tunnelInterface: "tun6",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun6").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return([]netlink.Route{{LinkIndex: 8}}, nil)
				return netLinker
			},
			expectedRoute: netlink.Route{LinkIndex: 8},
			found:         true,
		},
		"all_zeros_destination": {
			tunnelInterface: "tun7",
			mockNetLinker: func(ctrl *gomock.Controller) *MockNetLinker {
				netLinker := NewMockNetLinker(ctrl)
				netLinker.EXPECT().LinkByName("tun7").
					Return(netlink.Link{Index: 8}, nil)
				netLinker.EXPECT().RouteList(netlink.FamilyV6).
					Return([]netlink.Route{{
						LinkIndex: 8,
						Dst:       netip.MustParsePrefix("::/0"),
					}}, nil)
				return netLinker
			},
			expectedRoute: netlink.Route{
				LinkIndex: 8,
				Dst:       netip.MustParsePrefix("::/0"),
			},
			found: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			loop := &Loop{netLinker: testCase.mockNetLinker(ctrl)}

			route, found, err := loop.tunnelIPv6DefaultRoute(testCase.tunnelInterface)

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
