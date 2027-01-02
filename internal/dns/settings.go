package dns

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	cachemiddleware "github.com/qdm12/dns/v2/pkg/middlewares/cache"
	"github.com/qdm12/dns/v2/pkg/middlewares/cache/lru"
	filtermiddleware "github.com/qdm12/dns/v2/pkg/middlewares/filter"
	"github.com/qdm12/dns/v2/pkg/middlewares/filter/mapfilter"
	"github.com/qdm12/dns/v2/pkg/middlewares/localdns"
	"github.com/qdm12/dns/v2/pkg/provider"
	"github.com/qdm12/dns/v2/pkg/server"
	"github.com/qdm12/gluetun/internal/configuration/settings"
)

func (l *Loop) GetSettings() (settings settings.DNS) { return l.state.GetSettings() }

func (l *Loop) SetSettings(ctx context.Context, settings settings.DNS) (
	outcome string,
) {
	return l.state.SetSettings(ctx, settings)
}

func buildServerSettings(userSettings settings.DNS, dialer server.Dialer,
	filter *mapfilter.Filter, localResolvers []netip.Addr, logger Logger) (
	serverSettings server.Settings, err error,
) {
	serverSettings.Logger = logger

	serverSettings.Dialer = dialer

	if *userSettings.Caching {
		lruCache, err := lru.New(lru.Settings{})
		if err != nil {
			return server.Settings{}, fmt.Errorf("creating LRU cache: %w", err)
		}
		cacheMiddleware, err := cachemiddleware.New(cachemiddleware.Settings{
			Cache: lruCache,
		})
		if err != nil {
			return server.Settings{}, fmt.Errorf("creating cache middleware: %w", err)
		}
		serverSettings.Middlewares = append(serverSettings.Middlewares, cacheMiddleware)
	}

	filterMiddleware, err := filtermiddleware.New(filtermiddleware.Settings{
		Filter: filter,
	})
	if err != nil {
		return server.Settings{}, fmt.Errorf("creating filter middleware: %w", err)
	}
	serverSettings.Middlewares = append(serverSettings.Middlewares, filterMiddleware)

	localResolversAddrPorts := selectLocalResolvers(userSettings.LocalNameservers, localResolvers)
	localDNSMiddleware, err := localdns.New(localdns.Settings{
		Resolvers:          localResolversAddrPorts,
		PublicNamesAsLocal: userSettings.PublicNamesAsLocal,
		// The middleware detects the system nameservers itself when it is
		// given none, so it needs the same exclusions.
		ExcludeOwnIPv4Addresses: true,
		ExcludeOwnIPv6Addresses: true,
		Logger:                  logger,
	})
	if err != nil {
		return server.Settings{}, fmt.Errorf("creating local DNS middleware: %w", err)
	}
	// Place after cache middleware, since we want to avoid caching for local
	// hostnames that may change regularly.
	// Place after filter middleware to avoid conflicts with the rebinding protection.
	serverSettings.Middlewares = append(serverSettings.Middlewares, localDNSMiddleware)

	return serverSettings, nil
}

// selectLocalResolvers returns the user configured local nameservers if any,
// otherwise the auto-detected resolver addresses using the default DNS port.
// Configuring local nameservers overrides auto-detection and makes
// [settings.DNS.PublicNameserverCIDRsAsLocal] ignored.
func selectLocalResolvers(configuredResolvers []netip.AddrPort,
	autoDetectedResolvers []netip.Addr,
) []netip.AddrPort {
	if len(configuredResolvers) > 0 {
		return configuredResolvers
	}

	resolvers := make([]netip.AddrPort, len(autoDetectedResolvers))
	const defaultDNSPort = 53
	for i, addr := range autoDetectedResolvers {
		resolvers[i] = netip.AddrPortFrom(addr, defaultDNSPort)
	}
	return resolvers
}

func buildProviders(userSettings settings.DNS, localSubnets []netip.Prefix,
	logger Logger,
) (providers []provider.Provider) {
	userDefinedPlainAddresses := userSettings.UpstreamType == settings.DNSUpstreamTypePlain &&
		len(userSettings.UpstreamPlainAddresses) > 0
	if !userDefinedPlainAddresses {
		providers = make([]provider.Provider, len(userSettings.Providers))
		providersData := provider.NewProviders()
		for i, providerName := range userSettings.Providers {
			var err error
			providers[i], err = providersData.Get(providerName)
			if err != nil {
				panic(err) // this should already had been checked
			}
		}
		return providers
	}

	providers = make([]provider.Provider, len(userSettings.UpstreamPlainAddresses))
	for i, addrPort := range userSettings.UpstreamPlainAddresses {
		addr := addrPort.Addr()
		if addr.IsPrivate() && !addr.IsLoopback() &&
			!slices.ContainsFunc(localSubnets, func(prefix netip.Prefix) bool {
				return prefix.Contains(addr)
			}) {
			logger.Warnf("DNS server address %s is not in local subnets, "+
				"make sure to specify it in FIREWALL_OUTBOUND_SUBNETS as %s",
				addr, netip.PrefixFrom(addr, addr.BitLen()))
		}

		providers[i] = provider.Provider{
			Name: addrPort.String(),
		}
		if addr.Is4() {
			providers[i].Plain.IPv4 = []netip.AddrPort{addrPort}
		} else {
			providers[i].Plain.IPv6 = []netip.AddrPort{addrPort}
		}
	}

	return providers
}
