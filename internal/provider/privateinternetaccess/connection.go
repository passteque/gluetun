package privateinternetaccess

import (
	"context"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

func (p *Provider) GetConnection(ctx context.Context, selection settings.ServerSelection, ipv6Supported bool) (
	connection models.Connection, err error,
) {
	defaults := connectionDefaults()

	return utils.GetConnection(ctx, p.Name(),
		p.storage, selection, defaults, ipv6Supported, p.connPicker)
}

// connectionDefaults returns the default OpenVPN ports of the encryption preset.
// They are only used when the user does not set a custom endpoint port.
func connectionDefaults() (defaults utils.ConnectionDefaults) {
	const wireguardPort = 0 // PIA does not support WireGuard for now
	const tcpPort, udpPort = 8443, 8080
	return utils.NewConnectionDefaults(tcpPort, udpPort, wireguardPort)
}
