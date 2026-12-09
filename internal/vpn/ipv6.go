package vpn

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/netlink"
)

// ipv6ProbeTimeout is how long a TCP connection to an IPv6 check address
// through the tunnel has to succeed or fail.
const ipv6ProbeTimeout = 3 * time.Second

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
	}
	if l.ipv6SupportLevel != netlink.IPv6Supported {
		// Either IPv6 internet was verified before the tunnel started, or the
		// routes of the tunnel are not managed by gluetun.
		return true
	}
	switch vpnSettings.Type {
	case vpn.Wireguard, vpn.AmneziaWg:
	default:
		// OpenVPN takes its IPv6 address and routes from the configuration pushed
		// by the server, in the main routing table.
		return true
	}

	link, err := l.netLinker.LinkByName(tunnelInterface)
	if err != nil {
		l.logger.Debug("cannot get tunnel link by name " + tunnelInterface + ": " + err.Error())
		return true
	}
	tunnelRoute, found := l.tunnelIPv6DefaultRoute(link.Index)
	if !found {
		// The tunnel does not route IPv6 traffic, which cannot hang because of it.
		return true
	}

	if l.tunnelRoutesIPv6(ctx) {
		return true
	}

	err = l.blackholeIPv6Route(tunnelRoute)
	if err != nil {
		l.logger.Warn("blackholing the default IPv6 route of tunnel " +
			tunnelInterface + ": " + err.Error())
		return true
	}
	l.logger.Warnf("no IPv6 check address could be reached through tunnel %s: "+
		"assuming the VPN provider does not route IPv6 and making IPv6 connections "+
		"fail fast instead of hanging. If this is wrong, set IPV6_CHECK_ADDRESSES to "+
		"an IPv6 address reachable through the tunnel.", tunnelInterface)
	return false
}

// tunnelIPv6DefaultRoute returns the default IPv6 route of the tunnel having
// the given link index, if there is one.
func (l *Loop) tunnelIPv6DefaultRoute(tunnelIndex uint32) (tunnelRoute netlink.Route, found bool) {
	routes, err := l.netLinker.RouteList(netlink.FamilyV6)
	if err != nil {
		l.logger.Debug("cannot list IPv6 routes: " + err.Error())
		return netlink.Route{}, false
	}
	for _, route := range routes {
		if route.LinkIndex != tunnelIndex {
			continue
		}
		if !isIPv6DefaultRoute(route) {
			continue
		}
		return route, true
	}
	return netlink.Route{}, false
}

// blackholeIPv6Route replaces a route with an unreachable one, so connections
// matching it fail with a host unreachable error instead of hanging.
func (l *Loop) blackholeIPv6Route(route netlink.Route) error {
	route.Type = netlink.RouteTypeUnreachable
	route.Scope = netlink.ScopeNowhere
	route.Gw = netip.Addr{}
	return l.netLinker.RouteReplace(route)
}

// tunnelRoutesIPv6 dials the IPv6 check addresses and reports whether any of
// them answers, meaning IPv6 traffic is routed. Note a provider can intercept
// DNS queries, so the plain HTTPS port of each check address is dialed too.
func (l *Loop) tunnelRoutesIPv6(ctx context.Context) (routed bool) {
	targets := ipv6ProbeAddresses(l.ipv6CheckAddresses)
	if len(targets) == 0 {
		l.logger.Debug("cannot verify IPv6 through the tunnel: no IPv6 check address is set")
		return true
	}

	probeCtx, cancel := context.WithTimeout(ctx, ipv6ProbeTimeout)
	defer cancel()

	// Buffered with the number of senders so a send never blocks: the reader
	// returns as soon as a target answers, before the other dials finish.
	routables := make(chan bool, len(targets))
	for _, target := range targets {
		go func() {
			routables <- l.dialIPv6Target(probeCtx, target)
		}()
	}

	for range targets {
		select {
		case routable := <-routables:
			if routable {
				return true
			}
		case <-probeCtx.Done():
			return false
		}
	}
	return false
}

// dialIPv6Target reports whether a TCP connection to the target can be stablished,
// or refused by the target, both proving the target is routed.
func (l *Loop) dialIPv6Target(ctx context.Context, target netip.AddrPort) (routable bool) {
	conn, err := l.dialer.DialContext(ctx, "tcp", target.String())
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return true
		}
		l.logger.Debug("dialing IPv6 check address " + target.String() + ": " + err.Error())
		return false
	}
	closeErr := conn.Close()
	if closeErr != nil {
		l.logger.Debug("closing connection to IPv6 check address " +
			target.String() + ": " + closeErr.Error())
	}
	return true
}

// ipv6ProbeAddresses returns the addresses to dial to verify IPv6 is routed,
// which is each IPv6 check address and the HTTPS port of it.
func ipv6ProbeAddresses(checkAddresses []netip.AddrPort) (targets []netip.AddrPort) {
	const (
		httpsPort = 443
		// A check address can be dialed twice, on its port and the HTTPS port.
		maxTargetsPerCheckAddress = 2
	)
	targets = make([]netip.AddrPort, 0, maxTargetsPerCheckAddress*len(checkAddresses))
	for _, checkAddress := range checkAddresses {
		if !checkAddress.Addr().Is6() {
			continue
		}
		targets = append(targets, checkAddress)
		if checkAddress.Port() != httpsPort {
			targets = append(targets, netip.AddrPortFrom(checkAddress.Addr(), httpsPort))
		}
	}
	return targets
}

// isIPv6DefaultRoute reports whether the route matches every IPv6 address,
// the destination of a default route being unset when listed by the kernel.
func isIPv6DefaultRoute(route netlink.Route) bool {
	if !route.Dst.IsValid() {
		return true
	}
	return route.Dst.Bits() == 0 && !route.Dst.Addr().Is4()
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
