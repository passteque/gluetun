package wireguard

import (
	"fmt"
	"math"
	"net/netip"
	"strings"

	"github.com/qdm12/gluetun/internal/cleanup"
	"github.com/qdm12/gluetun/internal/netlink"
)

func AddRoutes(linkIndex uint32, destinations []netip.Prefix,
	firewallMark uint32, netlinker NetLinker, logger Erroer,
) (err error) {
	for _, dst := range destinations {
		err = addRoute(linkIndex, dst, firewallMark, netlinker)
		if err == nil {
			continue
		}

		if dst.Addr().Is6() && strings.Contains(err.Error(), "permission denied") {
			logger.Errorf("cannot add route for IPv6 due to a permission denial. "+
				"Ignoring and continuing execution; "+
				"Please report to https://github.com/qdm12/gluetun/issues/998 if you find a fix. "+
				"Full error string: %s", err)
			continue
		}
		return fmt.Errorf("routing destination %s: %w", dst, err)
	}
	return nil
}

func addRoute(linkIndex uint32, dst netip.Prefix,
	firewallMark uint32, netlinker NetLinker,
) (err error) {
	family := netlink.FamilyV4
	if dst.Addr().Is6() {
		family = netlink.FamilyV6
	}
	route := netlink.Route{
		LinkIndex: linkIndex,
		Dst:       dst,
		Family:    family,
		Table:     firewallMark,
		Type:      netlink.RouteTypeUnicast,
		Scope:     netlink.ScopeUniverse,
		Proto:     netlink.ProtoStatic,
	}

	// Note a replace is used instead of an add: a route of the same destination
	// can be left behind by a previous run, or replaced by an unreachable route
	// of the IPv6 verification, and an add would fail with a file exists error.
	err = netlinker.RouteReplace(route)
	if err != nil {
		return fmt.Errorf(
			"replacing route for link with index %d, destination %s and table %d: %w",
			linkIndex, dst, firewallMark, err)
	}

	return err
}

// addUnreachableRoutes adds an unreachable route for each destination, with a
// low priority so the route through the Wireguard link is preferred.
// The kernel removes the routes of a link as soon as the link is down, while its
// IPv4 addresses are still assigned. Without another route for the destination in the
// table, packets of connections established through the tunnel would be routed by
// the main table out of the default route interface, and leak outside the VPN.
func addUnreachableRoutes(destinations []netip.Prefix, firewallMark uint32,
	netlinker NetLinker, cleanups *cleanup.Cleanups,
) error {
	seen := make(map[netip.Prefix]struct{}, len(destinations))
	for _, destination := range destinations {
		destination = destination.Masked()
		_, duplicate := seen[destination]
		if duplicate {
			continue
		}
		seen[destination] = struct{}{}

		family := netlink.FamilyV4
		if destination.Addr().Is6() {
			family = netlink.FamilyV6
		}
		// Do not use math.MaxUint32: it is the priority of the null entry the kernel keeps at the
		// root of each IPv6 routing table. Before Linux 4.15, replacing ::/0 with this priority
		// replaces and frees the null entry, which can panic the kernel, for example when the
		// route is removed.
		route := netlink.Route{
			Dst:      destination,
			Priority: math.MaxInt32,
			Family:   family,
			Table:    firewallMark,
			Type:     netlink.RouteTypeUnreachable,
			Scope:    netlink.ScopeNowhere,
			Proto:    netlink.ProtoStatic,
		}
		err := netlinker.RouteReplace(route)
		if err != nil {
			return fmt.Errorf("replacing unreachable route for destination %s: %w", destination, err)
		}
		const cleanupOrder = 9 // after the IP rules
		cleanups.Add("removing unreachable route", cleanupOrder, func() error {
			return netlinker.RouteDel(route)
		})
	}
	return nil
}
