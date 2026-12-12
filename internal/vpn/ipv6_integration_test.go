//go:build linux

package vpn

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_blackholeRoute_Integration tests [Loop.blackholeRoute] against the
// kernel: the black holed route is still there but no longer routes packets,
// and a new tunnel can take over the routing table of a black holed route.
func Test_blackholeRoute_Integration(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	testCases := map[string]struct {
		deleteTunnelLink bool
	}{
		"tunnel_link_kept":    {},
		"tunnel_link_deleted": {deleteTunnelLink: true},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logger := log.New(log.SetWriters(io.Discard))
			netlinker := netlink.New(logger)
			loop := &Loop{netLinker: netlinker, logger: logger}

			table := newRouteTable(t, netlinker)
			linkIndex, linkName := newTestLink(t, netlinker)

			// Note the route is added exclusively, so this fails here instead of
			// replacing the route of another user of the routing table.
			err := netlinker.RouteAdd(defaultRoute(linkIndex, table))
			require.NoError(t, err)

			route, found, err := loop.tunnelIPv6DefaultRoute(linkName)
			require.NoError(t, err)
			require.True(t, found)

			err = loop.blackholeRoute(route)
			require.NoError(t, err)

			blackholed, found := findRouteOfTable(t, netlinker, table)
			require.True(t, found, "the black holed route must still be listed")
			assert.Equal(t, uint8(netlink.RouteTypeUnreachable), blackholed.Type)

			if !testCase.deleteTunnelLink {
				// Note the black holed route cannot be deleted with the original
				// route value, the kernel matching the type and scope of the
				// route to delete. Here the route is replaced to restore it,
				// and it is removed with the link.
				err = netlinker.RouteReplace(defaultRoute(linkIndex, table))
				require.NoError(t, err)
				return
			}

			// Note the black holed route is not removed with the link of the
			// tunnel, which is why [wireguard.AddRoutes] replaces the routes of
			// a tunnel instead of adding them.
			err = netlinker.LinkDel(linkIndex)
			require.NoError(t, err)

			newLinkIndex, newLinkName := newTestLink(t, netlinker)
			err = netlinker.RouteReplace(defaultRoute(newLinkIndex, table))
			require.NoError(t, err)
			_, found, err = loop.tunnelIPv6DefaultRoute(newLinkName)
			require.NoError(t, err)
			assert.True(t, found, "the new tunnel must route IPv6 traffic again")
		})
	}
}

// newTestLink creates a bridge interface, used as a stand for a tunnel, and
// deletes it when the test ends. The name is drawn until no interface uses it.
func newTestLink(t *testing.T, netlinker *netlink.NetLink) (linkIndex uint32, name string) {
	t.Helper()

	const maxAttempts = 100
	for range maxAttempts {
		// Interface names cannot exceed 15 characters.
		n := rand.Uint32N(90_000_000) + 10_000_000 //nolint:gosec // Not cryptographic.
		name = fmt.Sprintf("gt-v6-%d", n)
		_, err := netlinker.LinkByName(name)
		if err == nil {
			continue
		}
		addedIndex, err := netlinker.LinkAdd(netlink.Link{
			DeviceType:  netlink.DeviceTypeNone,
			VirtualType: "bridge",
			Name:        name,
		})
		if err == nil {
			linkIndex = addedIndex
			break
		}
		// The name can have been taken between the check and the addition.
	}
	require.NotZero(t, linkIndex, "cannot find an available interface name")

	t.Cleanup(func() {
		_ = netlinker.LinkDel(linkIndex)
	})
	// A route cannot be added through a link that is down.
	err := netlinker.LinkSetUp(linkIndex)
	require.NoError(t, err)
	return linkIndex, name
}

// newRouteTable returns the number of a routing table used by no route yet.
// Note the table cannot be reserved, so a concurrent test can take it; the
// route of the caller is added exclusively to fail in this case.
func newRouteTable(t *testing.T, netlinker *netlink.NetLink) (table uint32) {
	t.Helper()

	const maxAttempts = 100
	for range maxAttempts {
		table = rand.Uint32N(55_000) + 10_000 //nolint:gosec // Not cryptographic.
		if _, found := findRouteOfTable(t, netlinker, table); !found {
			return table
		}
	}
	require.FailNow(t, "cannot find an available routing table")
	return 0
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

func findRouteOfTable(t *testing.T, netlinker *netlink.NetLink,
	table uint32,
) (route netlink.Route, found bool) {
	t.Helper()

	routes, err := netlinker.RouteList(netlink.FamilyAll)
	require.NoError(t, err)
	for _, route := range routes {
		if route.Table == table {
			return route, true
		}
	}
	return netlink.Route{}, false
}
