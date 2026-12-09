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

// newTestLink creates a bridge interface, used as a stand for a tunnel,
// and deletes it when the test ends.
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
		// The link can have been deleted by the test itself.
		_ = netlinker.LinkDel(linkIndex)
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

	route, found, err := loop.tunnelIPv6DefaultRoute(linkIndex)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, linkIndex, route.LinkIndex)
	assert.Equal(t, uint32(routeTable), route.Table)
	assert.Equal(t, uint8(netlink.RouteTypeUnicast), route.Type)

	// Note the index of another link cannot be used here: the tests run in
	// parallel and another one may have a default IPv6 route on it.
	route, found, err = loop.tunnelIPv6DefaultRoute(math.MaxUint32)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Equal(t, netlink.Route{}, route)
}

func Test_blackholeRoute_Integration(t *testing.T) {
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

	route, found, err := loop.tunnelIPv6DefaultRoute(linkIndex)
	require.NoError(t, err)
	require.True(t, found)

	err = loop.blackholeRoute(route)
	require.NoError(t, err)

	routes, err := netlinker.RouteList(netlink.FamilyV6)
	require.NoError(t, err)
	blackholed, found := findRouteOfTable(routes, routeTable)
	require.True(t, found, "the black holed route must still be listed")
	assert.Equal(t, uint8(netlink.RouteTypeUnreachable), blackholed.Type)

	// Note the black holed route cannot be deleted with the original route value,
	// the kernel matching the type and scope of the route to delete.
	// Here the route is replaced to restore it, and it is removed with the link.
	err = netlinker.RouteReplace(tunnelRoute)
	require.NoError(t, err)
}

// Test_blackholeRoute_linkDeletion_Integration tests the interaction between
// [blackholeRoute] and [wireguard.AddRoutes], which has to replace the routes
// of a tunnel instead of adding them.
func Test_blackholeRoute_linkDeletion_Integration(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	logger := log.New(log.SetWriters(io.Discard))
	netlinker := netlink.New(logger)
	loop := &Loop{netLinker: netlinker, logger: logger}

	const routeTable = 12347
	linkIndex := newTestLink(t, netlinker, "c")

	tunnelRoute := defaultRoute(linkIndex, routeTable)
	err := netlinker.RouteReplace(tunnelRoute)
	require.NoError(t, err)
	route, found, err := loop.tunnelIPv6DefaultRoute(linkIndex)
	require.NoError(t, err)
	require.True(t, found)
	err = loop.blackholeRoute(route)
	require.NoError(t, err)

	// Note the black holed route is not removed with the link of the tunnel.
	err = netlinker.LinkDel(linkIndex)
	require.NoError(t, err)

	newLinkIndex := newTestLink(t, netlinker, "d")
	newTunnelRoute := defaultRoute(newLinkIndex, routeTable)
	err = netlinker.RouteAdd(newTunnelRoute)
	require.Error(t, err, "the black holed route of the previous tunnel must collide")

	err = netlinker.RouteReplace(newTunnelRoute)
	require.NoError(t, err)
	_, found, err = loop.tunnelIPv6DefaultRoute(newLinkIndex)
	require.NoError(t, err)
	assert.True(t, found, "the new tunnel must route IPv6 traffic again")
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
