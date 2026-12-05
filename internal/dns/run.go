package dns

import (
	"context"
	"net"
	"net/netip"

	"github.com/qdm12/dns/v2/pkg/nameserver"
	"github.com/qdm12/gluetun/internal/constants"
)

func (l *Loop) Run(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	var err error
	settings := l.GetSettings()
	l.localResolvers, err = nameserver.GetPrivateDNSServersWithPublicCIDRsAsLocal(settings.PublicNameserverCIDRsAsLocal)
	if err != nil {
		l.logger.Error("getting private DNS servers: " + err.Error())
		return
	}

	interfaceAddrs, err := net.InterfaceAddrs()
	if err != nil {
		l.logger.Debug("listing network interface addresses: " + err.Error())
	}
	// A resolver can be an address of this container, in which case forwarding
	// single-label questions to it would loop back to the local DNS server.
	l.localResolvers = dropOwnAddresses(l.localResolvers,
		containerAddresses(interfaceAddrs), l.logger)

	select {
	case <-l.start:
	case <-ctx.Done():
		return
	}

	for ctx.Err() == nil {
		// Upper scope variables for the DNS forwarder server only
		// Their values are to be used if DOT=off
		var runError <-chan error

		for {
			settings = l.GetSettings()
			var err error
			if *settings.ServerEnabled { //nolint:nestif
				runError, err = l.setupServer(ctx, settings)
				if err == nil {
					l.logger.Infof("ready and using DNS server with %s upstream resolvers", settings.UpstreamType)
					err = l.updateFiles(ctx, settings)
					if err != nil {
						l.logger.Warn("downloading block lists failed, skipping: " + err.Error())
					}
					break
				}
			} else {
				err = l.usePlainServers(settings.UpstreamPlainAddresses)
				if err == nil {
					l.logger.Infof("ready and using plain DNS resolvers: %v", settings.UpstreamPlainAddresses)
					break
				}
			}

			l.signalOrSetStatus(constants.Crashed)
			if ctx.Err() != nil {
				return
			}
			l.logAndWait(ctx, err)
		}

		l.backoffTime = defaultBackoffTime
		l.signalOrSetStatus(constants.Running)

		l.userTrigger = false

		l.checkResolvers(ctx, *settings.ResolversCheck)

		exitLoop := l.runWait(ctx, runError)
		if exitLoop {
			return
		}
	}
}

func (l *Loop) runWait(ctx context.Context, runError <-chan error) (exitLoop bool) {
	for {
		select {
		case <-ctx.Done():
			l.stopServerIfAny()
			// TODO revert OS and Go nameserver when exiting
			return true
		case <-l.stop:
			l.userTrigger = true
			l.logger.Info("stopping")
			l.stopServerIfAny()
			l.stopped <- struct{}{}
		case <-l.start:
			l.userTrigger = true
			l.logger.Info("starting")
			return false
		case err := <-runError: // unexpected error
			l.statusManager.SetStatus(constants.Crashed)
			l.logAndWait(ctx, err)
			return false
		}
	}
}

func (l *Loop) stopServerIfAny() {
	if l.server == nil {
		return
	}
	stopErr := l.server.Stop()
	if stopErr != nil {
		l.logger.Error("stopping server: " + stopErr.Error())
	}
}

// containerAddresses returns the addresses of this container's network interfaces.
func containerAddresses(interfaceAddrs []net.Addr) []netip.Addr {
	addresses := make([]netip.Addr, 0, len(interfaceAddrs))
	for _, interfaceAddr := range interfaceAddrs {
		ipNet, ok := interfaceAddr.(*net.IPNet)
		if !ok {
			continue
		}

		address, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}

		addresses = append(addresses, address.Unmap())
	}
	return addresses
}

// dropOwnAddresses removes the resolvers which are addresses of this container,
// to avoid forwarding single-label questions back to the local DNS server.
// The result is never nil so that no system resolvers are used as a fallback.
func dropOwnAddresses(resolvers, ownAddresses []netip.Addr, logger Logger) []netip.Addr {
	ownAddressSet := make(map[netip.Addr]struct{}, len(ownAddresses))
	for _, ownAddress := range ownAddresses {
		ownAddressSet[ownAddress] = struct{}{}
	}

	kept := make([]netip.Addr, 0, len(resolvers))
	for _, resolver := range resolvers {
		_, isOwnAddress := ownAddressSet[resolver.Unmap()]
		if isOwnAddress {
			logger.Debug("not using local DNS resolver " + resolver.String() +
				": it is an address of this container")
			continue
		}
		kept = append(kept, resolver)
	}
	return kept
}
