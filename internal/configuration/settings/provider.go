package settings

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/validate"
	"github.com/qdm12/gotree"
)

// Provider contains settings specific to a VPN provider.
type Provider struct {
	// Name is the VPN service provider name.
	// It cannot be the empty string in the internal state.
	Name string `json:"name"`
	// ServerSelection is the settings to
	// select the VPN server.
	ServerSelection ServerSelection `json:"server_selection"`
	// PortForwarding is the settings about port forwarding.
	PortForwarding PortForwarding `json:"port_forwarding"`
	// AllowAPIWithoutVPN is true to allow API communication with the VPN
	// provider when the VPN is not connected yet, to get dynamic information
	// such as the default ports. It is off by default to keep no networking
	// possible outside of the VPN tunnel.
	AllowAPIWithoutVPN *bool `json:"allow_api_without_vpn"`
}

// TODO v4 remove pointer for receiver (because of Surfshark).
func (p *Provider) validate(vpnType string, filterChoicesGetter FilterChoicesGetter, warner Warner) (err error) {
	// Validate Name
	var validNames []string
	switch vpnType {
	case vpn.AmneziaWg:
		validNames = []string{providers.Custom}
	case vpn.OpenVPN:
		validNames = providers.AllWithCustom()
		validNames = append(validNames, "pia") // Retro-compatibility
		// Remove Mullvad since it no longer supports OpenVPN as of January 15th, 2026
		mullvadIndex := slices.Index(validNames, providers.Mullvad)
		validNames[mullvadIndex], validNames[len(validNames)-1] = validNames[len(validNames)-1], validNames[mullvadIndex]
		validNames = validNames[:len(validNames)-1]
		sort.Strings(validNames)
	case vpn.Wireguard:
		validNames = []string{
			providers.Airvpn,
			providers.Custom,
			providers.Fastestvpn,
			providers.Ivpn,
			providers.Mullvad,
			providers.Nordvpn,
			providers.Protonvpn,
			providers.Surfshark,
			providers.Windscribe,
		}
	}
	if err = validate.IsOneOf(p.Name, validNames...); err != nil {
		return fmt.Errorf("VPN provider name is not valid for %s: %w", vpnType, err)
	}

	err = p.ServerSelection.validate(p.Name, filterChoicesGetter, warner)
	if err != nil {
		return fmt.Errorf("server selection: %w", err)
	}

	err = p.PortForwarding.Validate(p.Name)
	if err != nil {
		return fmt.Errorf("port forwarding: %w", err)
	}

	err = p.validateCustomPIAPortForwarding(filterChoicesGetter)
	if err != nil {
		return fmt.Errorf("port forwarding: %w", err)
	}

	return nil
}

// validateCustomPIAPortForwarding checks a server name and a server hostname
// are available when PIA port forwarding is used with the custom provider.
func (p *Provider) validateCustomPIAPortForwarding(filterChoicesGetter FilterChoicesGetter) (err error) {
	if p.Name != providers.Custom || !*p.PortForwarding.Enabled ||
		*p.PortForwarding.Provider != providers.PrivateInternetAccess {
		return nil
	}

	if len(p.ServerSelection.Names) == 0 {
		return errors.New("server name is not set, set it with SERVER_NAMES")
	}

	if len(p.ServerSelection.Hostnames) > 0 {
		return nil
	}

	_, err = PIAServerHostname(filterChoicesGetter, p.ServerSelection.Names[0])
	if err != nil {
		return fmt.Errorf("%w; set the server hostname with SERVER_HOSTNAMES", err)
	}

	return nil
}

// PIAServerHostname returns the hostname of the Private Internet Access server
// named serverName, as found in the servers data. A server name can be listed
// with several hostnames, in which case the first one is returned.
func PIAServerHostname(filterChoicesGetter FilterChoicesGetter, serverName string) (
	hostname string, err error,
) {
	selection := ServerSelection{VPN: vpn.OpenVPN, Names: []string{serverName}}
	selection.setDefaults(providers.PrivateInternetAccess, false)

	servers, err := filterChoicesGetter.FilterServers(providers.PrivateInternetAccess, selection)
	if err != nil {
		return "", fmt.Errorf("finding hostname for server name %s: %w", serverName, err)
	}

	for _, server := range servers {
		if server.Hostname != "" {
			return server.Hostname, nil
		}
	}

	return "", fmt.Errorf("no hostname found for server name %s", serverName)
}

func (p *Provider) copy() (copied Provider) {
	return Provider{
		Name:               p.Name,
		ServerSelection:    p.ServerSelection.copy(),
		PortForwarding:     p.PortForwarding.Copy(),
		AllowAPIWithoutVPN: gosettings.CopyPointer(p.AllowAPIWithoutVPN),
	}
}

func (p *Provider) overrideWith(other Provider) {
	p.Name = gosettings.OverrideWithComparable(p.Name, other.Name)
	p.ServerSelection.overrideWith(other.ServerSelection)
	p.PortForwarding.OverrideWith(other.PortForwarding)
	p.AllowAPIWithoutVPN = gosettings.OverrideWithPointer(p.AllowAPIWithoutVPN, other.AllowAPIWithoutVPN)
}

func (p *Provider) setDefaults() {
	p.Name = gosettings.DefaultComparable(p.Name, providers.PrivateInternetAccess)
	p.PortForwarding.setDefaults()
	p.ServerSelection.setDefaults(p.Name, *p.PortForwarding.Enabled)
	p.AllowAPIWithoutVPN = gosettings.DefaultPointer(p.AllowAPIWithoutVPN, false)
}

func (p Provider) String() string {
	return p.toLinesNode().String()
}

func (p Provider) toLinesNode() (node *gotree.Node) {
	node = gotree.New("VPN provider settings:")
	node.Appendf("Name: %s", p.Name)
	node.AppendNode(p.ServerSelection.toLinesNode())
	node.AppendNode(p.PortForwarding.toLinesNode())
	if *p.AllowAPIWithoutVPN {
		node.Append("Allow API without VPN: yes")
	}
	return node
}

func (p *Provider) read(r *reader.Reader, vpnType string) (err error) {
	p.Name = readVPNServiceProvider(r, vpnType)

	err = p.ServerSelection.read(r, p.Name, vpnType)
	if err != nil {
		return fmt.Errorf("server selection: %w", err)
	}

	err = p.PortForwarding.read(r)
	if err != nil {
		return fmt.Errorf("port forwarding: %w", err)
	}

	p.AllowAPIWithoutVPN, err = r.BoolPtr("ALLOW_API_WITHOUT_VPN")
	if err != nil {
		return err
	}

	return nil
}

func readVPNServiceProvider(r *reader.Reader, vpnType string) (vpnProvider string) {
	vpnProvider = r.String("VPN_SERVICE_PROVIDER", reader.RetroKeys("VPNSP"))
	if vpnProvider == "" {
		if vpnType != vpn.Wireguard && r.Get("OPENVPN_CUSTOM_CONFIG") != nil {
			// retro compatibility
			return providers.Custom
		}
		return ""
	}

	vpnProvider = strings.ToLower(vpnProvider)
	if vpnProvider == "pia" { // retro compatibility
		return providers.PrivateInternetAccess
	}

	return vpnProvider
}
