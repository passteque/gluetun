package vpn

import (
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/stretchr/testify/assert"
)

func Test_getVPNInterface(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings     settings.VPN
		vpnInterface string
	}{
		"amneziawg": {
			settings: settings.VPN{
				Type:      vpn.AmneziaWg,
				AmneziaWg: settings.AmneziaWg{Wireguard: settings.Wireguard{Interface: "awg0"}},
			},
			vpnInterface: "awg0",
		},
		"openvpn": {
			settings: settings.VPN{
				Type:    vpn.OpenVPN,
				OpenVPN: settings.OpenVPN{Interface: "tun0"},
			},
			vpnInterface: "tun0",
		},
		"wireguard": {
			settings: settings.VPN{
				Type:      vpn.Wireguard,
				Wireguard: settings.Wireguard{Interface: "wg0"},
			},
			vpnInterface: "wg0",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			vpnInterface := getVPNInterface(testCase.settings)

			assert.Equal(t, testCase.vpnInterface, vpnInterface)
		})
	}
}
