package custom

import (
	"context"
	"fmt"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

// GetConnection gets the connection from the OpenVPN configuration file.
func (p *Provider) GetConnection(_ context.Context, selection settings.ServerSelection, _ bool) (
	connection models.Connection, err error,
) {
	switch selection.VPN {
	case vpn.OpenVPN:
		connection, err = getOpenVPNConnection(p.extractor, selection)
		if err != nil {
			return connection, err
		}
	case vpn.Wireguard, vpn.AmneziaWg:
		connection = getWireguardConnection(selection)
	default:
		return connection, fmt.Errorf("VPN type not supported for custom provider: %s", selection.VPN)
	}

	p.setHostname(&connection, selection)
	return connection, nil
}

// setHostname sets the hostname used for PIA port forwarding together with
// the custom provider, from SERVER_HOSTNAMES or else from the PIA servers data
// matching SERVER_NAMES. The settings validation makes sure one of these works
// when PIA port forwarding is enabled.
func (p *Provider) setHostname(connection *models.Connection, selection settings.ServerSelection) {
	switch {
	case len(selection.Hostnames) > 0:
		connection.Hostname = selection.Hostnames[0]
	case len(selection.Names) > 0:
		hostname, err := settings.PIAServerHostname(p.storage, selection.Names[0])
		if err == nil {
			connection.Hostname = hostname
		}
	}
}

func getOpenVPNConnection(extractor Extractor,
	selection settings.ServerSelection) (
	connection models.Connection, err error,
) {
	_, connection, err = extractor.Data(*selection.OpenVPN.ConfFile)
	if err != nil {
		return connection, fmt.Errorf("extracting connection: %w", err)
	}

	customPort := *selection.OpenVPN.CustomPort
	if customPort > 0 {
		connection.Port = customPort
	}

	// assume all custom provider servers support port forwarding
	connection.PortForward = true
	if len(selection.Names) > 0 {
		// Set the server name for PIA port forwarding code used
		// together with the custom provider.
		connection.ServerName = selection.Names[0]
	}

	return connection, nil
}

func getWireguardConnection(selection settings.ServerSelection) (
	connection models.Connection,
) {
	connection = models.Connection{
		Type:        vpn.Wireguard,
		IP:          selection.Wireguard.EndpointIP,
		Port:        *selection.Wireguard.EndpointPort,
		Protocol:    constants.UDP,
		PubKey:      selection.Wireguard.PublicKey,
		PortForward: true, // assume all custom provider servers support port forwarding
	}
	if len(selection.Names) > 0 {
		// Set the server name for PIA port forwarding code used
		// together with the custom provider.
		connection.ServerName = selection.Names[0]
	}
	return connection
}
