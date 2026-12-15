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

	testCases := map[string]struct {
		makeExtractor func(ctrl *gomock.Controller) *MockExtractor
		selection     settings.ServerSelection
		ipv6Supported bool
		connection    models.Connection
		errMessage    string
	}{
		"unsupported_vpn_type": {
			makeExtractor: NewMockExtractor,
			selection:     settings.ServerSelection{VPN: "other"},
			errMessage:    "VPN type not supported for custom provider: other",
		},
		"wireguard": {
			makeExtractor: NewMockExtractor,
			selection: settings.ServerSelection{
				VPN: vpn.Wireguard,
				Wireguard: settings.WireguardSelection{
					EndpointIP:   netip.MustParseAddr("192.0.2.1"),
					EndpointPort: new(uint16(1337)),
					PublicKey:    "public key",
				},
			},
			connection: models.Connection{
				Type: vpn.Wireguard, IP: netip.MustParseAddr("192.0.2.1"), Port: 1337,
				Protocol: constants.UDP, PubKey: "public key", PortForward: true,
			},
		},
		"wireguard_with_server_name_and_hostname": {
			makeExtractor: NewMockExtractor,
			selection: settings.ServerSelection{
				VPN:       vpn.Wireguard,
				Names:     []string{"name"},
				Hostnames: []string{"host.pvt.site"},
				Wireguard: settings.WireguardSelection{
					EndpointIP:   netip.MustParseAddr("192.0.2.1"),
					EndpointPort: new(uint16(1337)),
				},
			},
			connection: models.Connection{
				Type: vpn.Wireguard, IP: netip.MustParseAddr("192.0.2.1"), Port: 1337,
				Protocol: constants.UDP, PortForward: true,
				ServerName: "name", Hostname: "host.pvt.site",
			},
		},
		"openvpn_with_server_name_and_hostname": {
			makeExtractor: func(ctrl *gomock.Controller) *MockExtractor {
				extractor := NewMockExtractor(ctrl)
				extractor.EXPECT().Data("custom.conf").
					Return(nil, models.Connection{Type: vpn.OpenVPN, Port: 1194}, nil)
				return extractor
			},
			selection: settings.ServerSelection{
				VPN:       vpn.OpenVPN,
				Names:     []string{"name"},
				Hostnames: []string{"host.pvt.site"},
				OpenVPN: settings.OpenVPNSelection{
					ConfFile:   new("custom.conf"),
					CustomPort: new(uint16(0)),
				},
			},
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
			provider := New(testCase.makeExtractor(ctrl))

			connection, err := provider.GetConnection(t.Context(), testCase.selection, testCase.ipv6Supported)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.connection, connection)
		})
	}
}
