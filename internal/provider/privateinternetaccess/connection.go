package privateinternetaccess

import (
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/privateinternetaccess/presets"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

func (p *Provider) GetConnection(selection settings.ServerSelection, ipv6Supported bool) (
	connection models.Connection, err error,
) {
	defaults := connectionDefaults(*selection.OpenVPN.PIAEncPreset)

	return utils.GetConnection(p.Name(),
		p.storage, selection, defaults, ipv6Supported, p.connPicker)
}

// connectionDefaults returns the default OpenVPN ports of the encryption preset.
// They are only used when the user does not set a custom endpoint port.
func connectionDefaults(encPreset string) (defaults utils.ConnectionDefaults) {
	const wireguardPort = 0 // PIA does not support WireGuard
	switch encPreset {
	case presets.Normal:
		const tcpPort, udpPort = 502, 1198
		return utils.NewConnectionDefaults(tcpPort, udpPort, wireguardPort)
	case presets.Strong:
		const tcpPort, udpPort = 8443, 8080
		return utils.NewConnectionDefaults(tcpPort, udpPort, wireguardPort)
	}
	return defaults
}
