//go:build linux

package vpn

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestLink creates a bridge interface, used as a stand for a tunnel,
// and deletes it when the test ends. The name is generated until one is
// not used by an existing interface.
func newTestLink(t *testing.T, netlinker *netlink.NetLink) (linkIndex uint32) {
	t.Helper()

	const maxAttempts = 100
	for range maxAttempts {
		// Interface names cannot exceed 15 characters.
		n := rand.Uint32N(90_000_000) + 10_000_000 //nolint:gosec // Not cryptographic.
		name := fmt.Sprintf("gt-v6-%d", n)
		if _, err := netlinker.LinkByName(name); err == nil {
			continue
		}
		addedIndex, err := netlinker.LinkAdd(netlink.Link{
			DeviceType:  netlink.DeviceTypeNone,
			VirtualType: "bridge",
			Name:        name,
		})
		if err != nil {
			// The name can have been taken between the check and the addition.
			continue
		}
		linkIndex = addedIndex
		break
	}
	require.NotZero(t, linkIndex, "cannot find an available interface name")

	t.Cleanup(func() {
		// The link can have been deleted by the test itself.
		_ = netlinker.LinkDel(linkIndex)
	})
	// A route cannot be added through a link that is down.
	err := netlinker.LinkSetUp(linkIndex)
	require.NoError(t, err)
	return linkIndex
}

// newRouteTable returns the number of a routing table not used yet.
func newRouteTable(t *testing.T, netlinker *netlink.NetLink) (table uint32) {
	t.Helper()

	const maxAttempts = 100
	for range maxAttempts {
		table = rand.Uint32N(55_000) + 10_000 //nolint:gosec // Not cryptographic.
		_, found := findRouteOfTable(t, netlinker, netlink.FamilyV6, table)
		if !found {
			_, found = findRouteOfTable(t, netlinker, netlink.FamilyV4, table)
			if !found {
				return table
			}
		}
	}
	t.Fatal(t, "cannot find an available routing table")
	return 0
}

func Test_blackholeRoute_Integration(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	logger := log.New(log.SetWriters(io.Discard))
	netlinker := netlink.New(logger)
	loop := &Loop{netLinker: netlinker, logger: logger}

	table := newRouteTable(t, netlinker)
	linkIndex := newTestLink(t, netlinker)

	tunnelRoute := defaultRoute(linkIndex, table)
	err := netlinker.RouteReplace(tunnelRoute)
	require.NoError(t, err)

	route, found, err := loop.tunnelIPv6DefaultRoute(linkIndex)
	require.NoError(t, err)
	require.True(t, found)

	err = loop.blackholeRoute(route)
	require.NoError(t, err)

	blackholed, found := findRouteOfTable(t, netlinker, netlink.FamilyV6, table)
	require.True(t, found, "the black holed route must still be listed")
	assert.Equal(t, uint8(netlink.RouteTypeUnreachable), blackholed.Type)

	// Note the black holed route cannot be deleted with the original route value,
	// the kernel matching the type and scope of the route to delete.
	// Here the route is replaced to restore it, and it is removed with the link.
	err = netlinker.RouteReplace(tunnelRoute)
	require.NoError(t, err)
}

// Test_blackholeRoute_linkDeletion_Integration tests that a new tunnel can
// route IPv6 traffic again after a route has been black holed by [blackholeRoute]
// and the link of the tunnel deleted, which is why [wireguard.AddRoutes]
// replaces the routes of a tunnel instead of adding them.
func Test_blackholeRoute_linkDeletion_Integration(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	logger := log.New(log.SetWriters(io.Discard))
	netlinker := netlink.New(logger)
	loop := &Loop{netLinker: netlinker, logger: logger}

	table := newRouteTable(t, netlinker)
	linkIndex := newTestLink(t, netlinker)

	tunnelRoute := defaultRoute(linkIndex, table)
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

	newLinkIndex := newTestLink(t, netlinker)
	err = netlinker.RouteReplace(defaultRoute(newLinkIndex, table))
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

func findRouteOfTable(t *testing.T, netlinker *netlink.NetLink, family uint8,
	table uint32,
) (route netlink.Route, found bool) {
	t.Helper()

	routes, err := netlinker.RouteList(family)
	require.NoError(t, err)
	i := slices.IndexFunc(routes, func(route netlink.Route) bool {
		return route.Table == table
	})
	if i == -1 {
		return netlink.Route{}, false
	}
	return routes[i], true
}
