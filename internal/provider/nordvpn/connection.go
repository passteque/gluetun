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
	// NordVPN serves its v2 OpenVPN template on tcp 80 and udp 53, and the legacy
	// one on tcp 443 and udp 1194, servers being converted one at a time.
	// Every server serves tcp 80, but udp 53 is often intercepted by local DNS
	// filters, so udp 1194 - served by every server - stays the UDP default.
	// See https://github.com/passteque/gluetun/issues/3572
	// and https://github.com/passteque/gluetun/issues/3612
	defaults := utils.NewConnectionDefaults(80, 1194, 51820) //nolint:mnd
	return utils.GetConnection(ctx, p.Name(),
		p.storage, selection, defaults, ipv6Supported, p.connPicker)
}
