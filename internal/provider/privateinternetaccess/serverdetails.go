package privateinternetaccess

import (
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

// setServerDetails fills in the server name and hostname not already set, from the
// servers data. They are already set for Private Internet Access connections, but
// not necessarily when using port forwarding with the custom provider.
// The hostname is left empty if it cannot be found.
func (p *Provider) setServerDetails(objects *utils.PortForwardObjects) (err error) {
	if objects.ServerName != "" && objects.Hostname != "" {
		return nil
	}

	server, found, err := p.findServer(objects.ServerIP, objects.ServerName)
	switch {
	case err != nil && objects.ServerName == "":
		return err
	case found:
		if objects.ServerName == "" {
			objects.ServerName = server.ServerName
		}
		if objects.Hostname == "" {
			objects.Hostname = server.Hostname
		}
	}

	if objects.ServerName == "" {
		return errors.New("server name is not set and cannot be found in the servers data, " +
			"set it with SERVER_NAMES")
	}
	return nil
}

// findServer finds a server in the servers data, by IP address first, since it is
// narrower than the server name, and then by server name.
func (p *Provider) findServer(ip netip.Addr, name string) (
	server models.Server, found bool, err error,
) {
	var servers []models.Server
	for _, protocol := range []string{constants.UDP, constants.TCP} {
		selection := settings.ServerSelection{
			VPN:     vpn.OpenVPN,
			OpenVPN: settings.OpenVPNSelection{Protocol: protocol},
		}.WithDefaults(p.Name())
		protocolServers, err := p.storage.FilterServers(p.Name(), selection)
		if err != nil {
			return server, false, err
		}
		servers = append(servers, protocolServers...)
	}

	for _, candidate := range servers {
		if !slices.Contains(candidate.IPs, ip) {
			continue
		}
		// An IP address can be listed with several server names, prefer the one given.
		if !found || strings.EqualFold(candidate.ServerName, name) {
			server, found = candidate, true
		}
	}
	if found || name == "" {
		return server, found, nil
	}

	index := slices.IndexFunc(servers, func(candidate models.Server) bool {
		return strings.EqualFold(candidate.ServerName, name)
	})
	if index < 0 {
		return server, false, nil
	}
	return servers[index], true, nil
}
