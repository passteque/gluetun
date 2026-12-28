package vpn

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/pmtud"
	pconstants "github.com/qdm12/gluetun/internal/pmtud/constants"
	"github.com/qdm12/gluetun/internal/pmtud/tcp"
	"github.com/qdm12/gluetun/internal/version"
	"github.com/qdm12/log"
)

type tunnelUpData struct {
	upCommand string
	// Healthcheck
	serverIP netip.Addr
	pmtud    tunnelUpPMTUDData
	// Port forwarding
	vpnIntf        string
	serverName     string // used for PIA
	hostname       string // used for PIA
	canPortForward bool   // used for PIA
	username       string // used for PIA
	password       string // used for PIA
	portForwarder  PortForwarder
}

type tunnelUpPMTUDData struct {
	// enabled is notably false if the user specifies a custom MTU.
	enabled bool
	// vpnType is used to find the maximum VPN header overhead.
	// It can be [vpn.Wireguard] or [vpn.OpenVPN].
	vpnType string
	// network is used to find the network level header overhead.
	// It can be [constants.UDP] or [constants.TCP].
	network string
	// icmpAddrs is the list of addresses to use for ICMP path MTU discovery.
	// Each address should handle ICMP packets for PMTUD to work.
	icmpAddrs []netip.Addr
	// tcpAddrs is the list of addresses to use for TCP path MTU discovery.
	// Each address should have a listening TCP server on the port specified.
	tcpAddrs []netip.AddrPort
}

func (l *Loop) onTunnelUp(ctx, loopCtx context.Context, data tunnelUpData) {
	vpnSettings := l.GetSettings()
	switch vpnType := vpnSettings.Type; vpnType {
	case vpn.Wireguard, vpn.AmneziaWg:
		l.logger.Infof("%s setup is complete. "+
			"Note %s is a silent protocol and it may or may not work, without giving any error message. "+
			"Typically i/o timeout errors indicate the %s connection is not working.",
			vpnType, vpnType, vpnType)
	}

	ipv6 := l.tunnelRoutesIPv6(ctx, data.vpnIntf, vpnSettings)
	if !ipv6 {
		l.blackholeTunnelIPv6Route(data.vpnIntf, vpnSettings)
	}

	l.client.CloseIdleConnections()

	for _, vpnPort := range l.vpnInputPorts {
		err := l.fw.SetAllowedPort(ctx, vpnPort, data.vpnIntf)
		if err != nil {
			l.logger.Error("cannot allow input port through firewall: " + err.Error())
		}
	}

	if data.pmtud.enabled {
		mtuLogger := l.logger.New(log.SetComponent("MTU discovery"))
		err := updateToMaxMTU(ctx, data.vpnIntf, data.pmtud.vpnType,
			data.pmtud.network, ipv6, data.pmtud.icmpAddrs, data.pmtud.tcpAddrs,
			l.netLinker, l.routing, l.fw, mtuLogger)
		if err != nil {
			mtuLogger.Error(err.Error())
		}
	}

	// The DNS server has been started at program start; it now has internet
	// connectivity to download its block lists.
	l.dnsLooper.OnInternet(ctx)

	if !l.waitForStartupDelay(ctx) {
		return
	}

	// Claim exclusive ownership of the health checker after any previous run stops,
	// avoiding races between stopping and reconfiguring/restarting it.
	healthDone, ok := l.claimHealthDone(ctx)
	if !ok {
		return
	}

	icmpTargetIPs := l.healthSettings.ICMPTargetIPs
	if len(icmpTargetIPs) == 1 && icmpTargetIPs[0].IsUnspecified() {
		icmpTargetIPs = []netip.Addr{data.serverIP}
	}
	l.healthChecker.SetConfig(l.healthSettings.TargetAddresses, icmpTargetIPs,
		l.healthSettings.SmallCheckType, !*l.healthSettings.RestartVPN)

	healthErrCh, err := l.healthChecker.Start(ctx)
	if err != nil {
		close(healthDone)
		if ctx.Err() != nil {
			return
		}
		l.healthServer.SetError(err)
		if *l.healthSettings.RestartVPN {
			// Note this restart call must be done in a separate goroutine
			// from the VPN loop goroutine.
			l.restartVPN(loopCtx, err)
			return
		}
		l.logger.Warnf("(ignored) healthchecker start failed: %s", err)
		l.logger.Info("👉 See https://github.com/qdm12/gluetun-wiki/blob/main/faq/healthcheck.md")
	} else {
		if ctx.Err() != nil {
			_ = l.healthChecker.Stop()
			close(healthDone)
			return
		}
		l.healthServer.SetError(nil)
		// Start collecting health errors asynchronously so auto-healing does not wait
		// for the remaining post-up tasks below.
		go l.collectHealthErrors(ctx, loopCtx, healthDone, healthErrCh)
	}

	err = l.publicip.RunOnce(ctx)
	if err != nil {
		l.logger.Error("getting public IP address information: " + err.Error())
	}

	if l.versionInfo {
		l.versionInfo = false // only get the version information once
		message, err := version.GetMessage(ctx, l.buildInfo, l.client)
		if err != nil {
			l.logger.Error("cannot get version information: " + err.Error())
		} else {
			l.logger.Info(message)
		}
	}

	if data.upCommand != "" {
		commandString := strings.ReplaceAll(data.upCommand, "{{VPN_INTERFACE}}", data.vpnIntf)
		err := l.cmder.RunAndLog(context.Background(), commandString, l.logger)
		if err != nil {
			l.logger.Error("failed to run VPN up command: " + err.Error())
		}
	}

	err = l.startPortForwarding(data)
	if err != nil {
		l.logger.Error(err.Error())
	}

	_, err = l.boringPoll.Start()
	if err != nil {
		l.logger.Error("cannot start boring poll: " + err.Error())
	}
}

func (l *Loop) waitForStartupDelay(ctx context.Context) (completed bool) {
	if l.healthSettings.StartupDelay == nil || *l.healthSettings.StartupDelay <= 0 {
		return ctx.Err() == nil
	}
	l.logger.Infof("waiting %s before running initial healthcheck...", *l.healthSettings.StartupDelay)
	timerC, stopTimer := l.newTimer(*l.healthSettings.StartupDelay)
	select {
	case <-timerC:
		return ctx.Err() == nil
	case <-ctx.Done():
		stopTimer()
		return false
	}
}

func (l *Loop) collectHealthErrors(ctx, loopCtx context.Context,
	done chan<- struct{}, healthErrCh <-chan error,
) {
	closeDone := sync.OnceFunc(func() { close(done) })
	defer closeDone()
	var previousHealthErr error
	for {
		select {
		case <-ctx.Done():
			_ = l.healthChecker.Stop()
			return
		case healthErr := <-healthErrCh:
			l.healthServer.SetError(healthErr)
			if healthErr != nil {
				if *l.healthSettings.RestartVPN {
					// Note this restart call must be done in a separate goroutine
					// from the VPN loop goroutine.
					_ = l.healthChecker.Stop()
					closeDone()
					l.restartVPN(loopCtx, healthErr)
					return
				}
				l.logger.Warnf("(ignored) healthcheck failed: %s", healthErr)
				l.logger.Info("👉 See https://github.com/qdm12/gluetun-wiki/blob/main/faq/healthcheck.md")
			} else {
				l.resetBackoff()
				if previousHealthErr != nil {
					l.logger.Info("healthcheck passed successfully after previous failure(s)")
				}
			}
			previousHealthErr = healthErr
		}
	}
}

func (l *Loop) restartVPN(ctx context.Context, healthErr error) {
	l.logger.Warnf("restarting VPN because it failed to pass the healthcheck: %s", healthErr)
	l.logger.Info("👉 See https://github.com/qdm12/gluetun-wiki/blob/main/faq/healthcheck.md")
	l.logger.Info("DO NOT OPEN AN ISSUE UNLESS YOU HAVE READ AND TRIED EVERY POSSIBLE SOLUTION")
	restartSeq := l.getRestartSeq()
	outcome, err := l.statusManager.ApplyStatus(ctx, constants.Stopped)
	if err != nil {
		l.logger.Warnf("restarting vpn: %s", err)
		return
	}
	if outcome != constants.Stopped.String() {
		return
	}

	waitCtx, cancel, ok := l.startRestartWait(ctx, restartSeq)
	if !ok {
		return
	}
	defer cancel()

	backoff := l.getAndAdvanceBackoff()
	l.logger.Infof("waiting %s before retrying VPN connection...", backoff)
	timerC, stopTimer := l.newTimer(backoff)
	select {
	case <-timerC:
	case <-waitCtx.Done():
		stopTimer()
		return
	}

	_, err = l.statusManager.ApplyStatus(waitCtx, constants.Running)
	if err != nil && waitCtx.Err() == nil {
		l.logger.Warnf("restarting vpn: %s", err)
	}
}

// isPMTUDEnabled returns false if the user specifies a custom MTU.
func isPMTUDEnabled(settings settings.VPN) bool {
	switch settings.Type {
	case vpn.AmneziaWg:
		return *settings.AmneziaWg.Wireguard.MTU == 0
	case vpn.Wireguard:
		return *settings.Wireguard.MTU == 0
	default:
		return true
	}
}

func updateToMaxMTU(ctx context.Context, vpnInterface string,
	vpnType, network string, ipv6 bool, icmpAddrs []netip.Addr, tcpAddrs []netip.AddrPort,
	netlinker NetLinker, routing Routing, firewall tcp.Firewall, logger *log.Logger,
) error {
	logger.Info("finding maximum MTU, this can take up to 6 seconds")

	vpnRoutes, err := routing.VPNRoutes(vpnInterface)
	if err != nil {
		return fmt.Errorf("getting VPN routes: %w", err)
	}

	link, err := netlinker.LinkByName(vpnInterface)
	if err != nil {
		return fmt.Errorf("getting VPN interface by name: %w", err)
	}

	originalMTU := link.MTU

	vpnLinkMTU := pmtud.MaxTheoreticalVPNMTU(vpnType, network, ipv6)

	// Setting the VPN link MTU to 1500 might interrupt the connection until
	// the new MTU is set again, but this is necessary to find the highest valid MTU.
	logger.Debugf("VPN interface %s MTU temporarily set to %d", vpnInterface, vpnLinkMTU)

	err = netlinker.LinkSetMTU(link.Index, vpnLinkMTU)
	if err != nil {
		return fmt.Errorf("setting VPN interface %s MTU to %d: %w", vpnInterface, vpnLinkMTU, err)
	}

	if !ipv6 {
		icmpAddrs = slices.DeleteFunc(icmpAddrs, func(addr netip.Addr) bool {
			return addr.Is6()
		})
		tcpAddrs = slices.DeleteFunc(tcpAddrs, func(addr netip.AddrPort) bool {
			return addr.Addr().Is6()
		})
	}

	const pingTimeout = time.Second
	vpnLinkMTU, err = pmtud.PathMTUDiscover(ctx, icmpAddrs, tcpAddrs,
		vpnLinkMTU, pingTimeout, firewall, logger)
	if err != nil {
		vpnLinkMTU = originalMTU
		logger.Infof("reverting VPN interface %s MTU to %d (due to: %s)",
			vpnInterface, originalMTU, err)
	} else {
		logger.Infof("setting VPN interface %s MTU to maximum valid MTU %d", vpnInterface, vpnLinkMTU)
	}

	err = setTCPMSSOnVPNRoutes(vpnLinkMTU, vpnRoutes, netlinker)
	if err != nil {
		err = fmt.Errorf("setting safe TCP MSS for MTU %d: %w", vpnLinkMTU, err)
		vpnLinkMTU = originalMTU
		logger.Infof("reverting VPN interface %s MTU to %d (due to: %s)",
			vpnInterface, originalMTU, err)
	}

	err = netlinker.LinkSetMTU(link.Index, vpnLinkMTU)
	if err != nil {
		return fmt.Errorf("setting VPN interface %s MTU to %d: %w", vpnInterface, vpnLinkMTU, err)
	}

	return nil
}

func setTCPMSSOnVPNRoutes(mtu uint32, routes []netlink.Route, netlinker NetLinker) error {
	for _, route := range routes {
		ipHeaderLength := pconstants.IPv4HeaderLength
		if route.Dst.Addr().Is6() {
			ipHeaderLength = pconstants.IPv6HeaderLength
		}
		const mysteriousOverhead = 20 // most likely TCP options, such as the 12B of timestamps
		overhead := ipHeaderLength + pconstants.BaseTCPHeaderLength + mysteriousOverhead
		mss := mtu - overhead
		route.AdvMSS = mss
		err := netlinker.RouteReplace(route)
		if err != nil {
			return fmt.Errorf("replacing route %v: %w", route, err)
		}
	}
	return nil
}
