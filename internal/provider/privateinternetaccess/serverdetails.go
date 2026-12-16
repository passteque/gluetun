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
	if err != nil {
		if objects.ServerName == "" {
			return fmt.Errorf("server name is not set and cannot be found in the servers data, "+
				"set it with SERVER_NAMES: %w", err)
		}
		return nil // only the hostname can be missing
	}

	// Note all servers in the servers data have their server name set.
	if objects.ServerName == "" {
		objects.ServerName = server.ServerName
	}
	if objects.Hostname == "" {
		objects.Hostname = server.Hostname
	}
	return nil
}

// findServer finds a server in the servers data using its IP address. An IP address
// can be listed with several server names, so the server with the given server name
// is preferred, if any, otherwise the first server with this IP address is returned.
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

	var serversOtherName []models.Server
	for _, candidate := range servers {
		switch {
		case !slices.Contains(candidate.IPs, ip):
			continue
		case name == "" || strings.EqualFold(candidate.ServerName, name):
			return candidate, nil
		default:
			serversOtherName = append(serversOtherName, candidate)
		}
	}

	if len(serversOtherName) == 0 {
		return server, fmt.Errorf("no server found for IP address %s", ip)
	}
	return serversOtherName[0], nil
}
