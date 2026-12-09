//go:build linux

package vpn

import (
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestLink creates a bridge interface, used as a stand for a tunnel, and
// deletes it when the test ends.
func newTestLink(t *testing.T, netlinker *netlink.NetLink, suffix string) (linkIndex uint32) {
	t.Helper()

	link := netlink.Link{
		DeviceType:  netlink.DeviceTypeNone,
		VirtualType: "bridge",
		Name:        fmt.Sprintf("gt-v6-%s-%d", suffix, os.Getpid()%1000),
	}
	linkIndex, err := netlinker.LinkAdd(link)
	require.NoError(t, err)
	t.Cleanup(func() {
		err := netlinker.LinkDel(linkIndex)
		assert.NoError(t, err)
	})
	// A route cannot be added through a link that is down.
	err = netlinker.LinkSetUp(linkIndex)
	require.NoError(t, err)
	return linkIndex
}

func Test_tunnelIPv6DefaultRoute_Integration(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	logger := log.New(log.SetWriters(io.Discard))
	netlinker := netlink.New(logger)
	loop := &Loop{netLinker: netlinker, logger: logger}

	const routeTable = 12345
	linkIndex := newTestLink(t, netlinker, "a")

	err := netlinker.RouteReplace(defaultRoute(linkIndex, routeTable))
	require.NoError(t, err)
	err = netlinker.RouteReplace(netlink.Route{
		LinkIndex: linkIndex,
		Dst:       netip.MustParsePrefix("2001:db8::/32"),
		Family:    netlink.FamilyV6,
		Table:     routeTable,
		Type:      netlink.RouteTypeUnicast,
		Scope:     netlink.ScopeUniverse,
		Proto:     netlink.ProtoStatic,
	})
	require.NoError(t, err)

	route, found := loop.tunnelIPv6DefaultRoute(linkIndex)
	require.True(t, found)
	assert.Equal(t, linkIndex, route.LinkIndex)
	assert.Equal(t, uint32(routeTable), route.Table)
	assert.Equal(t, uint8(netlink.RouteTypeUnicast), route.Type)

	// Note the index of another link cannot be used here: the tests run in
	// parallel and another one may have a default IPv6 route on it.
	route, found = loop.tunnelIPv6DefaultRoute(math.MaxUint32)
	assert.False(t, found)
	assert.Equal(t, netlink.Route{}, route)
}

func Test_blackholeIPv6Route_Integration(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	logger := log.New(log.SetWriters(io.Discard))
	netlinker := netlink.New(logger)
	loop := &Loop{netLinker: netlinker, logger: logger}

	const routeTable = 12346
	linkIndex := newTestLink(t, netlinker, "b")

	tunnelRoute := defaultRoute(linkIndex, routeTable)
	err := netlinker.RouteReplace(tunnelRoute)
	require.NoError(t, err)
	t.Cleanup(func() {
		err := netlinker.RouteDel(tunnelRoute)
		assert.NoError(t, err)
	})

	route, found := loop.tunnelIPv6DefaultRoute(linkIndex)
	require.True(t, found)

	err = loop.blackholeIPv6Route(route)
	require.NoError(t, err)

	routes, err := netlinker.RouteList(netlink.FamilyV6)
	require.NoError(t, err)
	blackholed, found := findRouteOfTable(routes, routeTable)
	require.True(t, found, "the black holed route must still be listed")
	assert.Equal(t, uint8(netlink.RouteTypeUnreachable), blackholed.Type)

	// The routes of a tunnel are added with a replace by [wireguard.AddRoutes]:
	// an unreachable route is not removed when the link of the tunnel is deleted,
	// and adding the route of a new tunnel would fail with a file exists error.
	err = netlinker.RouteAdd(tunnelRoute)
	require.Error(t, err)
	err = netlinker.RouteReplace(tunnelRoute)
	require.NoError(t, err)
}

func defaultRoute(linkIndex, table uint32) netlink.Route {
	return netlink.Route{
		LinkIndex: linkIndex,
		Dst:       netip.MustParsePrefix("::/0"),
		Family:    netlink.FamilyV6,
		Table:     table,
		Type:      netlink.RouteTypeUnicast,
		Scope:     netlink.ScopeUniverse,
		Proto:     netlink.ProtoStatic,
	}
}

func findRouteOfTable(routes []netlink.Route, table uint32) (route netlink.Route, found bool) {
	for _, route := range routes {
		if route.Table != table {
			continue
		}
		return route, true
	}
	return netlink.Route{}, false
}
