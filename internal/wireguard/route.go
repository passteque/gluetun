package wireguard

import (
	"fmt"
	"math"
	"net/netip"
	"strings"

	"github.com/qdm12/gluetun/internal/netlink"
)

func (w *Wireguard) addRoutes(link netlink.Link, destinations []netip.Prefix,
	firewallMark uint32,
) (err error) {
	for _, dst := range destinations {
		err = w.addRoute(link, dst, firewallMark)
		if err == nil {
			continue
		}

		if dst.Addr().Is6() && strings.Contains(err.Error(), "permission denied") {
			w.logger.Errorf("cannot add route for IPv6 due to a permission denial. "+
				"Ignoring and continuing execution; "+
				"Please report to https://github.com/qdm12/gluetun/issues/998 if you find a fix. "+
				"Full error string: %s", err)
			continue
		}
		return fmt.Errorf("adding route for destination %s: %w", dst, err)
	}
	return nil
}

func (w *Wireguard) addRoute(link netlink.Link, dst netip.Prefix,
	firewallMark uint32,
) (err error) {
	family := netlink.FamilyV4
	if dst.Addr().Is6() {
		family = netlink.FamilyV6
	}
	route := netlink.Route{
		LinkIndex: link.Index,
		Dst:       dst,
		Family:    family,
		Table:     int(firewallMark),
	}

	err = w.netlink.RouteAdd(route)
	if err != nil {
		return fmt.Errorf(
			"adding route for link %s, destination %s and table %d: %w",
			link.Name, dst, firewallMark, err)
	}

	return err
}

// addUnreachableRoutes adds an unreachable route for each destination, with a
// low priority so the route through the Wireguard link is preferred.
// The kernel removes the routes of a link as soon as the link is down, while
// its IPv4 addresses are still assigned. Without another route for the
// destination in the table, packets of connections established through the
// tunnel would be routed by the main table out of the default route
// interface, and leak outside the VPN.
func addUnreachableRoutes(destinations []netip.Prefix, firewallMark uint32,
	netlinker NetLinker, closers *closers,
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
		// The kernel route priority is a 32 bits unsigned integer, but the
		// netlink library uses an int, which is 32 bits on 32 bits platforms.
		// Therefore math.MaxInt32 is the lowest priority representable on
		// every supported platform.
		const lowestPriority = math.MaxInt32
		route := netlink.Route{
			Dst:      destination,
			Priority: lowestPriority,
			Family:   family,
			Table:    int(firewallMark),
			Type:     netlink.RouteTypeUnreachable,
			Scope:    netlink.ScopeNowhere,
		}
		err := netlinker.RouteReplace(route)
		if err != nil {
			return fmt.Errorf("replacing unreachable route for destination %s: %w",
				destination, err)
		}
		closers.add("removing unreachable route", stepNine, func() error {
			return netlinker.RouteDel(route)
		})
	}
	return nil
}
