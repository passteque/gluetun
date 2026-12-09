package updater

import (
	"context"
	"fmt"
	"slices"
	"sort"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
)

func (u *Updater) FetchServers(ctx context.Context, minServers int) (
	servers []models.Server, err error,
) {
	// Since SlickVPN website listing VPN servers https://www.slickvpn.com/locations/
	// went to become a pile of trash, we now hardcode the servers data below.
	// Only the 11 gateways still advertised by SlickVPN are kept, the 15 others
	// being decommissioned (see https://github.com/qdm12/gluetun-servers/issues/15).
	//nolint:goconst
	servers = []models.Server{
		{Hostname: "gw1.bos1.slickvpn.com", Region: "North America", Country: "United States", City: "Boston"},
		{Hostname: "gw1.cmh1.slickvpn.com", Region: "North America", Country: "United States", City: "Columbus"},
		{Hostname: "gw1.lax2.slickvpn.com", Region: "North America", Country: "United States", City: "Los Angeles"},
		{Hostname: "gw1.lga2.slickvpn.com", Region: "North America", Country: "United States", City: "New York"},
		{Hostname: "gw1.man2.slickvpn.com", Region: "Europe", Country: "United Kingdom", City: "Manchester"},
		{Hostname: "gw1.mci2.slickvpn.com", Region: "North America", Country: "United States", City: "Kansas City"},
		{Hostname: "gw1.stl1.slickvpn.com", Region: "North America", Country: "United States", City: "St Louis"},
		{Hostname: "gw2.ams3.slickvpn.com", Region: "Europe", Country: "Netherlands", City: "Amsterdam"},
		{Hostname: "gw2.hou1.slickvpn.com", Region: "North America", Country: "United States", City: "Houston"},
		{Hostname: "gw2.sin2.slickvpn.com", Region: "Asia", Country: "Singapore", City: "Singapore"},
		{Hostname: "gw2.slc1.slickvpn.com", Region: "North America", Country: "United States", City: "Salt Lake City"},
	}

	hosts := make([]string, len(servers))
	for i := range servers {
		hosts[i] = servers[i].Hostname
	}

	resolveSettings := parallelResolverSettings(hosts)
	hostToIPs, warnings, err := u.parallelResolver.Resolve(ctx, resolveSettings)
	for _, warning := range warnings {
		u.warner.Warn(warning)
	}
	if err != nil {
		return nil, fmt.Errorf("resolving hosts: %w", err)
	}

	// minServers is derived from the number of already stored servers, which can
	// be greater than the hardcoded list above since SlickVPN consolidated their
	// gateways. It is capped to the number of servers that can be found, less the
	// resolution failures tolerated by parallelResolverSettings, so a legitimate
	// consolidation does not fail every following update.
	const toleratedResolutionFailures = 1
	if minServers > len(servers)-toleratedResolutionFailures {
		minServers = len(servers) - toleratedResolutionFailures
	}

	if len(hostToIPs) < minServers {
		return nil, fmt.Errorf("%w: %d and expected at least %d",
			common.ErrNotEnoughServers, len(hostToIPs), minServers)
	}

	// A server whose hostname did not resolve is dropped rather than returned with
	// no IP address, which the caller rejects with server.HasMinimumInformation.
	servers = slices.DeleteFunc(servers, func(server models.Server) bool {
		IPs, ok := hostToIPs[server.Hostname]
		return !ok || len(IPs) == 0
	})

	for i := range servers {
		servers[i].VPN = vpn.OpenVPN
		servers[i].TCP = true
		servers[i].UDP = true
		servers[i].IPs = hostToIPs[servers[i].Hostname]
	}

	sort.Sort(models.SortableServers(servers))

	return servers, nil
}
