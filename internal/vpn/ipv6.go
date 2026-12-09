package vpn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/netlink"
)

// verifyIPv6ThroughTunnel reports whether IPv6 is used and usable on the tunnel.
//
// At the [netlink.IPv6Supported] level the IPv6 stack is enabled but the IPv6
// connectivity of the host was not verified: either there is no default IPv6
// route, for instance a container of an IPv4-only network with a link local
// IPv6 route only, or there is one but no IPv6 check address could be reached
// through it. In both cases nothing tells whether the VPN provider routes the
// IPv6 address of the user, and when it does not the IPv6 routes of the tunnel
// black hole IPv6 traffic: connections hang instead of failing fast.
// Each IPv6 check address is therefore dialed through the tunnel and, if none
// of them answers, the default IPv6 route of the tunnel is replaced with an
// unreachable one so IPv6 connections fail immediately.
//
// See https://github.com/passteque/gluetun/issues/3561 and
// https://github.com/passteque/gluetun/issues/3586
func (l *Loop) verifyIPv6ThroughTunnel(ctx context.Context, tunnelInterface string,
	vpnSettings settings.VPN,
) (ipv6Used bool) {
	ipv6Used = l.isIPv6Used(vpnSettings)
	if !ipv6Used {
		return false
	} else if l.ipv6SupportLevel != netlink.IPv6Supported {
		// Either IPv6 internet was verified before the tunnel started, or the
		// routes of the tunnel are not managed by gluetun.
		return true
	}
	switch vpnSettings.Type {
	case vpn.Wireguard, vpn.AmneziaWg:
	default:
		// OpenVPN takes its IPv6 address and routes from the configuration pushed
		// by the server, in the main routing table: there is no default IPv6
		// route of the tunnel to verify, and [isIPv6Used] checked the address
		// of the link.
		return true
	}

	link, err := l.netLinker.LinkByName(tunnelInterface)
	if err != nil {
		l.logger.Debug("cannot get tunnel link by name " + tunnelInterface + ": " + err.Error())
		return false
	}
	tunnelRoute, found, err := l.tunnelIPv6DefaultRoute(link.Index)
	if err != nil {
		l.logger.Warn("getting the default IPv6 route of tunnel " +
			tunnelInterface + ": " + err.Error())
		return false
	}
	if !found {
		// The tunnel does not route IPv6 traffic, which cannot hang because of it.
		return false
	}

	if l.tunnelRoutesIPv6(ctx) {
		return true
	}

	err = l.blackholeRoute(tunnelRoute)
	if err != nil {
		l.logger.Warn("blackholing the default IPv6 route of tunnel " +
			tunnelInterface + ": " + err.Error())
	}
	l.logger.Warnf("no IPv6 check address could be reached through tunnel %s: "+
		"assuming the VPN provider does not route IPv6 and making IPv6 connections "+
		"fail fast instead of hanging.", tunnelInterface)
	return false
}

func (l *Loop) tunnelIPv6DefaultRoute(tunnelIndex uint32) (
	tunnelRoute netlink.Route, found bool, err error,
) {
	routes, err := l.netLinker.RouteList(netlink.FamilyV6)
	if err != nil {
		return netlink.Route{}, false, fmt.Errorf("listing IPv6 routes: %w", err)
	}
	for _, route := range routes {
		if route.LinkIndex == tunnelIndex && isIPv6DefaultRoute(route) {
			return route, true, nil
		}
	}
	return netlink.Route{}, false, nil
}

// blackholeRoute replaces a route with an unreachable one, so connections
// matching it fail with a host unreachable error instead of hanging.
func (l *Loop) blackholeRoute(route netlink.Route) error {
	route.Type = netlink.RouteTypeUnreachable
	route.Scope = netlink.ScopeNowhere
	route.Gw = netip.Addr{}
	return l.netLinker.RouteReplace(route)
}

// tunnelRoutesIPv6 dials the IPv6 check addresses and reports whether any of
// them answers, meaning IPv6 traffic is routed through the tunnel.
func (l *Loop) tunnelRoutesIPv6(ctx context.Context) (routed bool) {
	const timeout = 3 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	routables := make(chan bool)
	for _, checkAddress := range l.ipv6CheckAddresses {
		go func() {
			routable := l.dialIPv6Target(ctx, checkAddress)
			select {
			case routables <- routable:
			case <-ctx.Done():
				// The reader stopped waiting, on a routable answer or on the
				// timeout, so the answer is not wanted anymore.
			}
		}()
	}

	// The tunnel is only black holed when a dial proves it does not route IPv6,
	// which cannot happen without any IPv6 check address set.
	routed = len(l.ipv6CheckAddresses) == 0
	for range l.ipv6CheckAddresses {
		select {
		case routable := <-routables:
			if routable {
				return true
			}
		case <-ctx.Done():
			return routed
		}
	}
	return routed
}

// dialIPv6Target reports whether a TCP connection to the target can be
// established, or refused by the target, both proving the target is routed.
func (l *Loop) dialIPv6Target(ctx context.Context, target netip.AddrPort) (routable bool) {
	conn, err := l.dialer.DialContext(ctx, "tcp", target.String())
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return true
		}
		l.logger.Debug("dialing IPv6 check address " + target.String() + ": " + err.Error())
		return false
	}
	err = conn.Close()
	if err != nil {
		l.logger.Debug("closing connection to IPv6 check address " +
			target.String() + ": " + err.Error())
	}
	return true
}

// onlyIPv6Addresses returns the addresses having an IPv6 address,
// which are the only usable ones to verify IPv6 is routed.
func onlyIPv6Addresses(addresses []netip.AddrPort) (ipv6Addresses []netip.AddrPort) {
	ipv6Addresses = make([]netip.AddrPort, 0, len(addresses))
	for _, address := range addresses {
		if !address.Addr().Is6() {
			continue
		}
		ipv6Addresses = append(ipv6Addresses, address)
	}
	return ipv6Addresses
}

// isIPv6DefaultRoute reports whether the route matches every IPv6 address,
// the destination of a default route being unset when listed by the kernel.
func isIPv6DefaultRoute(route netlink.Route) bool {
	if !route.Dst.IsValid() {
		return true
	}
	return route.Dst.Bits() == 0
}

func (l *Loop) isIPv6Used(settings settings.VPN) bool {
	if !l.ipv6SupportLevel.IsSupported() {
		return false
	}
	switch settings.Type {
	case vpn.AmneziaWg:
		for _, prefix := range settings.AmneziaWg.Wireguard.Addresses {
			if prefix.Addr().Is6() {
				return true
			}
		}
		return false
	case vpn.OpenVPN:
		link, err := l.netLinker.LinkByName(settings.OpenVPN.Interface)
		if err != nil {
			l.logger.Warnf("assuming IPv6 is not supported, cannot get OpenVPN link by name: %v", err)
			return false
		}
		ipv6Prefixes, err := l.netLinker.AddrList(link.Index, netlink.FamilyV6)
		if err != nil {
			l.logger.Warnf("assuming IPv6 is not supported, cannot list OpenVPN link addresses: %v", err)
			return false
		}
		for _, prefix := range ipv6Prefixes {
			if prefix.Addr().IsGlobalUnicast() && !prefix.Addr().IsPrivate() {
				return true
			}
		}
		return false
	case vpn.Wireguard:
		for _, prefix := range settings.Wireguard.Addresses {
			if prefix.Addr().Is6() {
				return true
			}
		}
		return false
	default:
		panic("vpn type not implemented: " + settings.Type)
	}
}
