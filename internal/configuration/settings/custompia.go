package settings

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

// Private Internet Access port forwarding can be used with the custom provider,
// and needs both the server name and the server hostname for TLS verification.

// setCustomPIAServer fills in the server name and hostname not set by the user,
// from the PIA servers data. The endpoint IP address is matched first since it is
// narrower than the server name, which can be listed with several hostnames.
func (p *Provider) setCustomPIAServer(filterChoicesGetter FilterChoicesGetter) (err error) {
	if p.Name != providers.Custom || p.PortForwarding.Enabled == nil ||
		!*p.PortForwarding.Enabled || *p.PortForwarding.Provider != providers.PrivateInternetAccess {
		return nil
	}

	selection := &p.ServerSelection
	var name, hostname string
	if len(selection.Names) > 0 {
		name = selection.Names[0]
	}
	if len(selection.Hostnames) > 0 {
		hostname = selection.Hostnames[0]
	}
	if name != "" && hostname != "" {
		return nil
	}

	server, found, err := findPIAServer(filterChoicesGetter, endpointIP(*selection), name)
	if err != nil {
		return err
	}

	if name == "" {
		if !found || server.ServerName == "" {
			return errors.New("server name is not set and cannot be found from the endpoint IP address, " +
				"set it with SERVER_NAMES")
		}
		selection.Names = []string{server.ServerName}
	}

	if hostname == "" {
		if !found || server.Hostname == "" {
			return fmt.Errorf("no hostname found for server name %s, set it with SERVER_HOSTNAMES", name)
		}
		selection.Hostnames = []string{server.Hostname}
	}

	return nil
}

// customHostnameChoices returns the hostnames accepted for the custom provider,
// which are the ones in the PIA servers data. If the data knows neither the
// hostname nor the server, it is most likely outdated, so the hostname given
// is accepted with a warning instead of leaving the user with no way through.
func customHostnameChoices(ss ServerSelection, filterChoicesGetter FilterChoicesGetter,
	warner Warner,
) (choices []string) {
	choices = filterChoicesGetter.GetFilterChoices(providers.PrivateInternetAccess).Hostnames
	hostname := ss.Hostnames[0]
	isHostname := func(choice string) bool { return strings.EqualFold(choice, hostname) }
	if slices.ContainsFunc(choices, isHostname) {
		return choices
	}

	var name string
	if len(ss.Names) > 0 {
		name = ss.Names[0]
	}
	_, serverKnown, err := findPIAServer(filterChoicesGetter, endpointIP(ss), name)
	if err == nil && serverKnown {
		return choices
	}

	warner.Warn(fmt.Sprintf("hostname %s and this server are not in the Private Internet Access "+
		"servers data, which is probably outdated: using the hostname anyway", hostname))
	return append(slices.Clone(choices), hostname)
}

// endpointIP returns the Wireguard endpoint IP address, or the zero value for
// OpenVPN, where the address is in the configuration file.
func endpointIP(ss ServerSelection) (ip netip.Addr) {
	switch ss.VPN {
	case vpn.Wireguard, vpn.AmneziaWg:
		return ss.Wireguard.EndpointIP
	default:
		return netip.Addr{}
	}
}

// findPIAServer finds a server in the PIA servers data, by IP address first
// and then by server name.
func findPIAServer(filterChoicesGetter FilterChoicesGetter, ip netip.Addr, name string) (
	server models.Server, found bool, err error,
) {
	var servers []models.Server
	for _, protocol := range []string{constants.UDP, constants.TCP} {
		selection := ServerSelection{VPN: vpn.OpenVPN, OpenVPN: OpenVPNSelection{Protocol: protocol}}
		selection.setDefaults(providers.PrivateInternetAccess, false)
		protocolServers, err := filterChoicesGetter.FilterServers(providers.PrivateInternetAccess, selection)
		if err != nil {
			return server, false, fmt.Errorf("reading Private Internet Access servers data: %w", err)
		}
		servers = append(servers, protocolServers...)
	}

	if ip.IsValid() {
		for _, candidate := range servers {
			if !slices.Contains(candidate.IPs, ip) {
				continue
			}
			if !found || strings.EqualFold(candidate.ServerName, name) {
				server, found = candidate, true
			}
		}
		if found {
			return server, true, nil
		}
	}

	if name != "" {
		index := slices.IndexFunc(servers, func(candidate models.Server) bool {
			return strings.EqualFold(candidate.ServerName, name)
		})
		if index >= 0 {
			return servers[index], true, nil
		}
	}

	return server, false, nil
}
