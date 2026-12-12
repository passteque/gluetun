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

// tunnelIPv6MayHang reports whether IPv6 connections can hang: IPv6 is used by
// the VPN, the routes of the tunnel are managed by gluetun, and the IPv6
// connectivity of the host was not verified before the tunnel started.
//
// At the [netlink.IPv6Supported] level the IPv6 stack is enabled but the IPv6
// connectivity of the host is unknown: either there is no default IPv6 route,
// for instance a container of an IPv4-only network with a link local IPv6
// route only, or there is one but no IPv6 check address could be reached
// through it. In both cases nothing tells whether the VPN provider routes the
// IPv6 address of the user, and when it does not the IPv6 routes of the tunnel
// black hole IPv6 traffic: connections hang instead of failing fast.
//
// See https://github.com/passteque/gluetun/issues/3561 and
// https://github.com/passteque/gluetun/issues/3586
func (l *Loop) tunnelIPv6MayHang(vpnSettings settings.VPN) bool {
	if !l.isIPv6Used(vpnSettings) {
		return false
	}
	if l.ipv6SupportLevel != netlink.IPv6Supported {
		// Either IPv6 internet was verified before the tunnel started, or the
		// routes of the tunnel are not managed by gluetun.
		return false
	}
	// OpenVPN takes its IPv6 address and routes from the configuration pushed
	// by the server, in the main routing table.
	return vpnSettings.Type == vpn.Wireguard || vpnSettings.Type == vpn.AmneziaWg
}

// tunnelRoutesIPv6 reports whether IPv6 traffic is routed through the tunnel of
// the given name. When it is not, [Loop.blackholeTunnelIPv6Route] makes the
// IPv6 connections fail fast instead of hanging.
func (l *Loop) tunnelRoutesIPv6(ctx context.Context, tunnelInterface string,
	vpnSettings settings.VPN,
) (routed bool) {
	if !l.tunnelIPv6MayHang(vpnSettings) {
		return l.isIPv6Used(vpnSettings)
	}
	_, found, err := l.tunnelIPv6DefaultRoute(tunnelInterface)
	if err != nil {
		l.logger.Warn("getting the default IPv6 route of tunnel " +
			tunnelInterface + ": " + err.Error())
		return false
	}
	if !found {
		// The tunnel does not route IPv6 traffic, which cannot hang because of it.
		return false
	}

	return l.probeIPv6CheckAddresses(ctx)
}

// blackholeTunnelIPv6Route replaces the default IPv6 route of the tunnel of the
// given name with an unreachable one, so IPv6 connections fail with a host
// unreachable error instead of hanging. It does nothing when the tunnel does
// not route IPv6 traffic.
func (l *Loop) blackholeTunnelIPv6Route(tunnelInterface string, vpnSettings settings.VPN) {
	if !l.tunnelIPv6MayHang(vpnSettings) {
		return
	}
	tunnelRoute, found, err := l.tunnelIPv6DefaultRoute(tunnelInterface)
	if err != nil {
		l.logger.Warn("getting the default IPv6 route of tunnel " +
			tunnelInterface + ": " + err.Error())
		return
	}
	if !found {
		return
	}

	err = l.blackholeRoute(tunnelRoute)
	if err != nil {
		l.logger.Warn("blackholing the default IPv6 route of tunnel " +
			tunnelInterface + ": " + err.Error())
		return
	}
	l.logger.Warnf("no IPv6 check address could be reached through tunnel %s: "+
		"assuming the VPN provider does not route IPv6 and making IPv6 connections "+
		"fail fast instead of hanging.", tunnelInterface)
}

// tunnelIPv6DefaultRoute returns the default IPv6 route of the tunnel of the
// given name, if there is one.
func (l *Loop) tunnelIPv6DefaultRoute(tunnelInterface string) (
	tunnelRoute netlink.Route, found bool, err error,
) {
	link, err := l.netLinker.LinkByName(tunnelInterface)
	if err != nil {
		return netlink.Route{}, false, fmt.Errorf("getting the link by name %s: %w",
			tunnelInterface, err)
	}
	routes, err := l.netLinker.RouteList(netlink.FamilyV6)
	if err != nil {
		return netlink.Route{}, false, fmt.Errorf("listing IPv6 routes: %w", err)
	}
	for _, route := range routes {
		if route.LinkIndex == link.Index &&
			(!route.Dst.IsValid() || route.Dst.Bits() == 0) {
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

// probeIPv6CheckAddresses dials the IPv6 check addresses and reports whether
// any of them answers.
func (l *Loop) probeIPv6CheckAddresses(ctx context.Context) (routable bool) {
	const timeout = 3 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	routables := make(chan bool)
	for _, checkAddress := range l.ipv6CheckAddresses {
		go func() {
			routables <- l.dialIPv6Target(ctx, checkAddress)
		}()
	}

	for range l.ipv6CheckAddresses {
		answer := <-routables
		if answer {
			routable = true
			// Stop the other dial operations, their answers being collected
			// and discarded.
			cancel()
		}
	}
	return routable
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
