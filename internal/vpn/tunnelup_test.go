package vpn

import (
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/stretchr/testify/assert"
)

func Test_isPMTUDEnabled(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings settings.VPN
		enabled  bool
	}{
		"amneziawg_default_mtu": {
			settings: settings.VPN{
				Type: vpn.AmneziaWg,
				AmneziaWg: settings.AmneziaWg{
					Wireguard: settings.Wireguard{MTU: new(uint32(0))},
				},
			},
			enabled: true,
		},
		"amneziawg_custom_mtu": {
			settings: settings.VPN{
				Type: vpn.AmneziaWg,
				AmneziaWg: settings.AmneziaWg{
					Wireguard: settings.Wireguard{MTU: new(uint32(1280))},
				},
			},
		},
		"openvpn": {
			settings: settings.VPN{Type: vpn.OpenVPN},
			enabled:  true,
		},
		"wireguard_default_mtu": {
			settings: settings.VPN{
				Type:      vpn.Wireguard,
				Wireguard: settings.Wireguard{MTU: new(uint32(0))},
			},
			enabled: true,
		},
		"wireguard_custom_mtu": {
			settings: settings.VPN{
				Type:      vpn.Wireguard,
				Wireguard: settings.Wireguard{MTU: new(uint32(1280))},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enabled := isPMTUDEnabled(testCase.settings)

			assert.Equal(t, testCase.enabled, enabled)
		})
	}
}
