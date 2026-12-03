package settings

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Provider_read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		environ  []string
		vpn      string
		expected Provider
	}{
		"pia_allow_api_without_vpn_not_set": {
			environ: []string{"VPN_SERVICE_PROVIDER=private internet access"},
			vpn:     vpn.OpenVPN,
			expected: Provider{
				Name:            providers.PrivateInternetAccess,
				ServerSelection: ServerSelection{VPN: vpn.OpenVPN},
			},
		},
		"pia_allow_api_without_vpn_on": {
			environ: []string{
				"VPN_SERVICE_PROVIDER=private internet access",
				"ALLOW_API_WITHOUT_VPN=on",
			},
			vpn: vpn.OpenVPN,
			expected: Provider{
				Name:               providers.PrivateInternetAccess,
				ServerSelection:    ServerSelection{VPN: vpn.OpenVPN},
				AllowAPIWithoutVPN: new(true),
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{env.New(env.Settings{Environ: testCase.environ})},
			})

			var settings Provider
			err := settings.read(settingsReader, testCase.vpn)
			require.NoError(t, err)

			assert.Equal(t, testCase.expected, settings)
		})
	}
}

func Test_Provider_setDefaults(t *testing.T) {
	t.Parallel()

	expected := Provider{
		Name: providers.PrivateInternetAccess,
		ServerSelection: ServerSelection{
			VPN:             vpn.OpenVPN,
			Mode:            "random",
			OwnedOnly:       new(false),
			FreeOnly:        new(false),
			PremiumOnly:     new(false),
			StreamOnly:      new(false),
			MultiHopOnly:    new(false),
			PortForwardOnly: new(false),
			SecureCoreOnly:  new(false),
			TorOnly:         new(false),
			OpenVPN: OpenVPNSelection{
				ConfFile:   new(""),
				Protocol:   constants.UDP,
				EndpointIP: netip.IPv4Unspecified(),
				CustomPort: new(uint16(0)),
			},
			Wireguard: WireguardSelection{
				EndpointIP:   netip.IPv4Unspecified(),
				EndpointPort: new(uint16(0)),
			},
		},
		PortForwarding: PortForwarding{
			Enabled:        new(false),
			Provider:       new(""),
			Filepath:       new("/tmp/gluetun/forwarded_port"),
			UpCommand:      new(""),
			DownCommand:    new(""),
			ListeningPorts: []uint16{0},
			PortsCount:     1,
		},
		AllowAPIWithoutVPN: new(false),
	}

	var settings Provider
	settings.setDefaults()

	assert.Equal(t, expected, settings)
}
