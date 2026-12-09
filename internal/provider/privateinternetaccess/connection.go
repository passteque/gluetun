package privateinternetaccess

import (
	"context"
	"fmt"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

func (p *Provider) GetConnection(ctx context.Context, selection settings.ServerSelection, ipv6Supported bool) (
	connection models.Connection, err error,
) {
	defaults := p.getConnectionDefaults(ctx)

	return utils.GetConnection(ctx, p.Name(),
		p.storage, selection, defaults, ipv6Supported, p.connPicker)
}

// getConnectionDefaults returns the default OpenVPN ports, replaced by the ones
// served by the private internet access API when the user allows API access
// without the VPN tunnel. The API payload is cached in memory, so it is not
// requested on every connection attempt.
func (p *Provider) getConnectionDefaults(ctx context.Context) (defaults utils.ConnectionDefaults) {
	defaults = connectionDefaults()
	if !p.allowAPIWithoutVPN {
		return defaults
	}

	apiDefaults, err := p.apiConnectionDefaults(ctx, defaults)
	if err != nil {
		p.warner.Warn(fmt.Sprintf(
			"getting default ports from the private internet access api: %v, "+
				"falling back on the built-in ports (tcp %d udp %d)",
			err, defaults.OpenVPNTCPPort, defaults.OpenVPNUDPPort,
		))
		return defaults
	}

	return apiDefaults
}

// connectionDefaults returns the built-in default OpenVPN ports, only used when
// the user does not set a custom endpoint port.
func connectionDefaults() (defaults utils.ConnectionDefaults) {
	const wireguardPort = 0 // PIA does not support WireGuard for now
	const tcpPort, udpPort = 8443, 8080
	return utils.NewConnectionDefaults(tcpPort, udpPort, wireguardPort)
}
