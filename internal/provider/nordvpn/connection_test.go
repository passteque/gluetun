package nordvpn

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Provider_GetConnection(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		selection     settings.ServerSelection
		ipv6Supported bool
		servers       []models.Server
		connection    models.Connection
	}{
		"tcp_default_port": {
			selection: settings.ServerSelection{
				OpenVPN: settings.OpenVPNSelection{Protocol: constants.TCP},
			}.WithDefaults(providers.Nordvpn),
			ipv6Supported: false,
			servers: []models.Server{
				{IPs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}},
			},
			connection: models.Connection{
				Type:     vpn.OpenVPN,
				IP:       netip.MustParseAddr("1.2.3.4"),
				Port:     80,
				Protocol: constants.TCP,
			},
		},
		"udp_default_port": {
			selection: settings.ServerSelection{
				OpenVPN: settings.OpenVPNSelection{Protocol: constants.UDP},
			}.WithDefaults(providers.Nordvpn),
			ipv6Supported: false,
			servers: []models.Server{
				{IPs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}},
			},
			connection: models.Connection{
				Type:     vpn.OpenVPN,
				IP:       netip.MustParseAddr("1.2.3.4"),
				Port:     1194,
				Protocol: constants.UDP,
			},
		},
		"udp_custom_port": {
			selection: settings.ServerSelection{
				OpenVPN: settings.OpenVPNSelection{
					Protocol:   constants.UDP,
					CustomPort: new(uint16(1234)),
				},
			}.WithDefaults(providers.Nordvpn),
			ipv6Supported: false,
			servers: []models.Server{
				{IPs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}},
			},
			connection: models.Connection{
				Type:     vpn.OpenVPN,
				IP:       netip.MustParseAddr("1.2.3.4"),
				Port:     1234,
				Protocol: constants.UDP,
			},
		},
		"ipv6_supported": {
			selection: settings.ServerSelection{
				OpenVPN: settings.OpenVPNSelection{Protocol: constants.UDP},
			}.WithDefaults(providers.Nordvpn),
			ipv6Supported: true,
			servers: []models.Server{
				{IPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
			},
			connection: models.Connection{
				Type:     vpn.OpenVPN,
				IP:       netip.MustParseAddr("2001:db8::1"),
				Port:     1194,
				Protocol: constants.UDP,
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)

			storage := common.NewMockStorage(ctrl)
			storage.EXPECT().FilterServers(providers.Nordvpn, testCase.selection).
				Return(testCase.servers, nil)

			connPicker := utils.NewConnectionPicker()
			provider := &Provider{storage: storage, connPicker: connPicker}

			connection, err := provider.GetConnection(t.Context(),
				testCase.selection, testCase.ipv6Supported)

			assert.NoError(t, err)
			assert.Equal(t, testCase.connection, connection)
		})
	}
}
