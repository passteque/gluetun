package privateinternetaccess

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

// setServerDetailsAsNeeded fills in the server name and hostname not already set, from
// the servers data. They are already set for Private Internet Access connections, but
// not necessarily when using port forwarding with the custom provider.
// It returns an error if the server name is not already set and cannot be found in
// the servers data. The hostname is left empty if it cannot be found.
func (p *Provider) setServerDetailsAsNeeded(objects *utils.PortForwardObjects) (err error) {
	if objects.ServerName != "" && objects.Hostname != "" {
		return nil
	}

	server, err := p.findServer(objects.ServerIP, objects.ServerName)
	switch {
	case err == nil:
		// Note all servers in the servers data have their server name set.
		if objects.ServerName == "" {
			objects.ServerName = server.ServerName
		}
		if objects.Hostname == "" {
			objects.Hostname = server.Hostname
		}
	case objects.ServerName == "":
		return fmt.Errorf("server name is not set and cannot be found in the servers data, "+
			"set it with SERVER_NAMES: %w", err)
	}
	return nil // only the hostname can be missing
}

// findServer finds a server in the servers data, by IP address first, since it is
// narrower than the server name, and then by server name.
func (p *Provider) findServer(ip netip.Addr, name string) (server models.Server, err error) {
	var servers []models.Server
	for _, protocol := range []string{constants.UDP, constants.TCP} {
		selection := settings.ServerSelection{
			VPN:     vpn.OpenVPN,
			OpenVPN: settings.OpenVPNSelection{Protocol: protocol},
		}.WithDefaults(p.Name())
		protocolServers, err := p.storage.FilterServers(p.Name(), selection)
		if err != nil {
			return server, fmt.Errorf("filtering %s servers: %w", protocol, err)
		}
		servers = append(servers, protocolServers...)
	}

	found := false
	for _, candidate := range servers {
		if !slices.Contains(candidate.IPs, ip) {
			continue
		}
		// An IP address can be listed with several server names, prefer the one given.
		if !found || strings.EqualFold(candidate.ServerName, name) {
			server, found = candidate, true
		}
	}
	if found {
		return server, nil
	}

	index := slices.IndexFunc(servers, func(candidate models.Server) bool {
		return name != "" && strings.EqualFold(candidate.ServerName, name)
	})
	if index < 0 {
		return server, fmt.Errorf("no server found for IP address %s and server name %q", ip, name)
	}
	return servers[index], nil
}
