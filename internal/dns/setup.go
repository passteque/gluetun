package dns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"

	"github.com/qdm12/dns/v2/pkg/middlewares/filter/update"
	"github.com/qdm12/dns/v2/pkg/nameserver"
	"github.com/qdm12/dns/v2/pkg/server"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gosettings/validate"
)

func (l *Loop) setupServer(ctx context.Context, settings settings.DNS) (runError <-chan error, err error) {
	var updateSettings update.Settings
	updateSettings.SetRebindingProtectionExempt(settings.Blacklist.RebindingProtectionExemptHostnames)
	updateSettings.SetAllowedHostnames(settings.Blacklist.AllowedHosts)
	updateSettings.SetPublicFQDNsAsLocal(settings.PublicNamesAsLocal)
	err = l.filter.Update(updateSettings) // note: this error is always nil for now
	if err != nil {
		return nil, fmt.Errorf("updating filter: %w", err)
	}

	upstreamResolvers := buildProviders(settings, l.localSubnets, l.logger)
	dialer, err := newRenewableDialer(func() (server.Dialer, error) {
		return buildDialer(settings, upstreamResolvers)
	})
	if err != nil {
		return nil, fmt.Errorf("creating dialer: %w", err)
	}

	serverSettings, err := buildServerSettings(settings, dialer, l.filter, l.localResolvers, l.logger)
	if err != nil {
		return nil, fmt.Errorf("building server settings: %w", err)
	}

	server, listeningAddr, runError, err := l.startServer(ctx, serverSettings)
	if err != nil {
		return nil, err
	}
	l.server = server
	l.dialer.Store(dialer)

	// use internal DNS server
	nameserver.UseDNSInternally(nameserver.SettingsInternalDNS{
		AddrPort: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), listeningAddr.Port()),
	})
	err = nameserver.UseDNSSystemWide(nameserver.SettingsSystemDNS{
		ResolvPath: l.resolvConf,
	})
	if err != nil {
		l.logger.Error(err.Error())
	}

	return runError, nil
}

//nolint:ireturn // The server is replaced by a mock in tests.
func (l *Loop) startServer(ctx context.Context,
	serverSettings server.Settings,
) (
	dnsServer dnsServer, listeningAddr netip.AddrPort,
	runError <-chan error, err error,
) {
	serverSettings.SetDefaults()
	dnsServer, err = l.newServer(serverSettings)
	if err != nil {
		if errors.Is(err, validate.ErrPrivilegedPort) &&
			*serverSettings.ListeningAddress != ":0" {
			serverSettings.ListeningAddress = new(":0")
			return l.startServer(ctx, serverSettings)
		}
		return nil, netip.AddrPort{}, nil, fmt.Errorf("creating server: %w", err)
	}

	runError, err = dnsServer.Start(ctx)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) &&
			*serverSettings.ListeningAddress != ":0" {
			serverSettings.ListeningAddress = new(":0")
			return l.startServer(ctx, serverSettings)
		}
		return nil, netip.AddrPort{}, nil, fmt.Errorf("starting server: %w", err)
	}

	listeningAddr, err = dnsServer.ListeningAddress()
	if err != nil {
		stopErr := dnsServer.Stop()
		if stopErr != nil {
			err = errors.Join(err, fmt.Errorf("stopping server: %w", stopErr))
		}
		return nil, netip.AddrPort{}, nil,
			fmt.Errorf("getting server listening address: %w", err)
	}

	const defaultDNSPort = 53
	if listeningAddr.Port() != defaultDNSPort {
		l.logger.Info(fmt.Sprintf("redirecting port 53 to port %d", listeningAddr.Port()))
		err = l.portRedirector.RedirectPort(ctx, "*", defaultDNSPort, listeningAddr.Port())
		if err != nil {
			stopErr := dnsServer.Stop()
			if stopErr != nil {
				err = errors.Join(err, fmt.Errorf("stopping server: %w", stopErr))
			}
			return nil, netip.AddrPort{}, nil,
				fmt.Errorf("redirecting port %d to %d: %w",
					defaultDNSPort, listeningAddr.Port(), err)
		}
		l.redirectedDNSPort = listeningAddr.Port()
	}

	return dnsServer, listeningAddr, runError, nil
}

func (l *Loop) usePlainServers(addrPorts []netip.AddrPort) (err error) {
	nameserver.UseDNSInternally(nameserver.SettingsInternalDNS{
		AddrPort: addrPorts[0],
	})
	addresses := make([]netip.Addr, len(addrPorts))
	for i, addrPort := range addrPorts {
		const defaultDNSPort = 53
		if addrPort.Port() != defaultDNSPort {
			return fmt.Errorf("invalid DNS port: %d, must be %d", addrPort.Port(), defaultDNSPort)
		}
		addresses[i] = addrPort.Addr()
	}
	err = nameserver.UseDNSSystemWide(nameserver.SettingsSystemDNS{
		IPs:        addresses,
		ResolvPath: l.resolvConf,
	})
	if err != nil {
		return fmt.Errorf("using DNS system wide: %w", err)
	}
	return nil
}
