package netlink

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

func (n *NetLink) IsIPv6Supported() (supported bool, err error) {
	routes, err := n.RouteList(FamilyV6)
	if err != nil {
		return false, fmt.Errorf("listing IPv6 routes: %w", err)
	}

	// Check each route for IPv6 due to Podman bug listing IPv4 routes
	// as IPv6 routes at container start, see:
	// https://github.com/qdm12/gluetun/issues/1241#issuecomment-1333405949
	for _, route := range routes {
		sourceIsIPv6 := route.Src.IsValid() && route.Src.Is6()
		destinationIsIPv6 := route.Dst.IsValid() && route.Dst.Addr().Is6()
		// Skip routes that can never deliver packets, in particular
		// `unreachable default dev lo` routes that some kernels install
		// in containers without IPv6. The netlink library synthesizes a
		// `::/0` destination for them, and `::` is the unspecified
		// address, not the loopback one, so they would otherwise be
		// wrongly counted as IPv6 support.
		// See: https://github.com/qdm12/gluetun/issues/3444
		switch {
		case !sourceIsIPv6 && !destinationIsIPv6,
			destinationIsIPv6 && route.Dst.Addr().IsLoopback(),
			isUnusableRouteType(route.Type):
			continue
		}

		link, err := n.LinkByIndex(route.LinkIndex)
		if err != nil {
			return false, fmt.Errorf("finding link corresponding to route: %w", err)
		}

		n.debugLogger.Debugf("IPv6 is supported by link %s", link.Name)
		return true, nil
	}

	n.debugLogger.Debugf("IPv6 is not supported after searching %d routes",
		len(routes))
	return false, nil
}

// IsIPv6Internet reports if the Internet is reachable through IPv6, tested by
// dialing well-known IPv6 addresses over TCP. IPv6 routes are not enough:
// link local routes exist on every IPv6 enabled interface of a host without
// IPv6 access to the Internet, for which a VPN tunnel is what brings IPv6 to
// its containers. Only a successful dial proves IPv6 access to the Internet,
// and IPv6 VPN endpoints are unreachable without it.
//
// It must be called before the firewall is enabled, since the firewall drops
// the outbound traffic it probes.
func (n *NetLink) IsIPv6Internet(ctx context.Context) (supported bool) {
	const protocol = "tcp"
	const dialTimeout = time.Second
	dialer := &net.Dialer{Timeout: dialTimeout}
	for _, checkAddress := range [...]netip.AddrPort{
		netip.MustParseAddrPort("[2606:4700:4700::1111]:53"), // Cloudflare
		netip.MustParseAddrPort("[2001:4860:4860::8888]:53"), // Google
	} {
		conn, err := dialer.DialContext(ctx, protocol, checkAddress.String())
		if err != nil {
			n.debugLogger.Debugf("IPv6 query to %s failed: %s", checkAddress, err)
			continue
		}
		err = conn.Close()
		if err != nil {
			n.debugLogger.Debugf("closing connection to %s: %s", checkAddress, err)
		}
		n.debugLogger.Debugf("IPv6 internet is accessible")
		return true
	}

	n.debugLogger.Debugf("IPv6 internet is not accessible")
	return false
}

// isUnusableRouteType reports whether a route of the given type can
// never deliver packets, and therefore cannot be evidence of IPv6
// support.
func isUnusableRouteType(routeType int) bool {
	switch routeType {
	case RouteTypeUnreachable, RouteTypeProhibit, RouteTypeBlackhole:
		return true
	default:
		return false
	}
}
