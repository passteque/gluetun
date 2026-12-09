package nordvpn

import (
	"context"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

func (p *Provider) GetConnection(ctx context.Context, selection settings.ServerSelection, ipv6Supported bool) (
	connection models.Connection, err error,
) {
	// NordVPN is moving its OpenVPN endpoints from tcp 443 to tcp 80,
	// and from udp 1194 to udp 53, see https://github.com/passteque/gluetun/issues/3572
	defaults := utils.NewConnectionDefaults(80, 53, 51820) //nolint:mnd
	return utils.GetConnection(ctx, p.Name(),
		p.storage, selection, defaults, ipv6Supported, p.connPicker)
}
