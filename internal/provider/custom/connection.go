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
		return getOpenVPNConnection(p.extractor, selection)
	case vpn.Wireguard, vpn.AmneziaWg:
		return getWireguardConnection(selection), nil
	default:
		return connection, fmt.Errorf("VPN type not supported for custom provider: %s", selection.VPN)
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
	setPIAPortForwardNames(&connection, selection)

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
	setPIAPortForwardNames(&connection, selection)
	return connection
}

// setPIAPortForwardNames sets the server name and hostname used by the
// PIA port forwarding code together with the custom provider, for the
// TLS verification of the port forwarding API. The hostname defaults
// to the server name if no hostname is specified.
func setPIAPortForwardNames(connection *models.Connection, selection settings.ServerSelection) {
	if len(selection.Names) > 0 {
		connection.ServerName = selection.Names[0]
	}
	if len(selection.Hostnames) > 0 {
		connection.Hostname = selection.Hostnames[0]
	} else {
		connection.Hostname = connection.ServerName
	}
}
