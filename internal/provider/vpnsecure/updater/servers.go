package updater

import (
	"context"
	"fmt"
	"sort"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
)

func (u *Updater) FetchServers(ctx context.Context, minServers int) (
	servers []models.Server, err error,
) {
	locations, err := fetchLocations(ctx, u.client, u.warner)
	if err != nil {
		return nil, fmt.Errorf("fetching locations: %w", err)
	}

	serverCount := 0
	for _, location := range locations {
		serverCount += location.serverCount
	}
	if serverCount < minServers {
		return nil, fmt.Errorf("%w: %d servers found and expected at least %d",
			common.ErrNotEnoughServers, serverCount, minServers)
	}

	hts := make(hostToServer, serverCount)
	for _, location := range locations {
		city := location.city()
		for number := 1; number <= location.serverCount; number++ {
			hostname := location.hostname(number)
			hts[hostname] = models.Server{
				Country:  location.country,
				City:     city,
				Hostname: hostname,
			}
		}
	}

	hosts := hts.toHostsSlice()

	resolveSettings := parallelResolverSettings(hosts)
	hostToIPs, warnings, err := u.parallelResolver.Resolve(ctx, resolveSettings)
	for _, warning := range warnings {
		u.warner.Warn(warning)
	}
	if err != nil {
		return nil, err
	}

	hts.adaptWithIPs(hostToIPs)

	if len(hts) < minServers {
		return nil, fmt.Errorf("%w: %d servers resolved and expected at least %d",
			common.ErrNotEnoughServers, len(hts), minServers)
	}

	servers = hts.toServersSlice()

	for i := range servers {
		servers[i].VPN = vpn.OpenVPN
		servers[i].UDP = true
		servers[i].TCP = true
	}

	sort.Sort(models.SortableServers(servers))

	return servers, nil
}
