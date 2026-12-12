package custom

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Provider_GetConnection(t *testing.T) {
	t.Parallel()

	port := uint16(1337)
	noPort := uint16(0)
	confFile := "custom.conf"

	testCases := map[string]struct {
		selection  settings.ServerSelection
		extracted  *models.Connection // nil if no configuration file must be read
		connection models.Connection
		errMessage string
	}{
		"unsupported_vpn_type": {
			selection:  settings.ServerSelection{VPN: "other"},
			errMessage: "VPN type not supported for custom provider: other",
		},
		"wireguard": {
			selection: settings.ServerSelection{
				VPN: vpn.Wireguard,
				Wireguard: settings.WireguardSelection{
					EndpointIP:   netip.MustParseAddr("192.0.2.1"),
					EndpointPort: &port,
					PublicKey:    "public key",
				},
			},
			connection: models.Connection{
				Type: vpn.Wireguard, IP: netip.MustParseAddr("192.0.2.1"), Port: port,
				Protocol: constants.UDP, PubKey: "public key", PortForward: true,
			},
		},
		"wireguard_with_server_name_and_hostname": {
			selection: settings.ServerSelection{
				VPN:       vpn.Wireguard,
				Names:     []string{"name"},
				Hostnames: []string{"host.pvt.site"},
				Wireguard: settings.WireguardSelection{
					EndpointIP:   netip.MustParseAddr("192.0.2.1"),
					EndpointPort: &port,
				},
			},
			connection: models.Connection{
				Type: vpn.Wireguard, IP: netip.MustParseAddr("192.0.2.1"), Port: port,
				Protocol: constants.UDP, PortForward: true,
				ServerName: "name", Hostname: "host.pvt.site",
			},
		},
		"openvpn_with_server_name_and_hostname": {
			selection: settings.ServerSelection{
				VPN:       vpn.OpenVPN,
				Names:     []string{"name"},
				Hostnames: []string{"host.pvt.site"},
				OpenVPN: settings.OpenVPNSelection{
					ConfFile:   &confFile,
					CustomPort: &noPort,
				},
			},
			extracted: &models.Connection{Type: vpn.OpenVPN, Port: 1194},
			connection: models.Connection{
				Type: vpn.OpenVPN, Port: 1194, PortForward: true,
				ServerName: "name", Hostname: "host.pvt.site",
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			extractor := NewMockExtractor(ctrl)
			if testCase.extracted != nil {
				extractor.EXPECT().Data(confFile).Return(nil, *testCase.extracted, nil)
			}
			provider := New(extractor)

			connection, err := provider.GetConnection(t.Context(), testCase.selection, false)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, testCase.connection, connection)
		})
	}
}
