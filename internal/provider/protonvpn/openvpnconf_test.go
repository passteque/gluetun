package protonvpn

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/openvpn"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

func Test_Provider_OpenVPNConfig(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		provider        *Provider
		connection      models.Connection
		openvpnSettings settings.OpenVPN
		ipv6Supported   bool
		lines           []string
	}{
		"tcp": {
			provider: &Provider{},
			connection: models.Connection{
				IP:       netip.AddrFrom4([4]byte{192, 0, 2, 1}),
				Port:     443,
				Protocol: constants.TCP,
			},
			openvpnSettings: settings.OpenVPN{User: new("user")}.WithDefaults(providers.Protonvpn),
			ipv6Supported:   false,
			lines: []string{
				"client",
				"nobind",
				"tls-exit",
				"auth-nocache",
				"mute-replay-warnings",
				"auth-retry none",
				"suppress-timestamps",
				"hand-window 20",
				"dev tun0",
				"verb 1",
				"proto tcp-client",
				"remote 192.0.2.1 443",
				"auth-user-pass " + openvpn.AuthConf,
				"pull-filter ignore \"auth-token\"",
				"key-direction 1",
				"reneg-sec 0",
				"remote-cert-tls server",
				"data-ciphers-fallback aes-256-gcm",
				"data-ciphers aes-256-gcm",
				"auth sha512",
				"tun-mtu-extra 32",
				"mssfix 1450",
				"pull-filter ignore \"tun-ipv6\"",
				"pull-filter ignore \"route-ipv6\"",
				"pull-filter ignore \"ifconfig-ipv6\"",
				"<ca>",
				"-----BEGIN CERTIFICATE-----",
				caCertificate,
				"-----END CERTIFICATE-----",
				"</ca>",
				"<tls-crypt>",
				"-----BEGIN OpenVPN Static key V1-----",
				tlsCryptKey,
				"-----END OpenVPN Static key V1-----",
				"</tls-crypt>",
				"",
			},
		},
		"udp": {
			provider: &Provider{},
			connection: models.Connection{
				IP:       netip.AddrFrom4([4]byte{192, 0, 2, 1}),
				Port:     443,
				Protocol: constants.UDP,
			},
			openvpnSettings: settings.OpenVPN{User: new("user")}.WithDefaults(providers.Protonvpn),
			ipv6Supported:   false,
			lines: []string{
				"client",
				"nobind",
				"tls-exit",
				"auth-nocache",
				"mute-replay-warnings",
				"auth-retry none",
				"suppress-timestamps",
				"hand-window 20",
				"dev tun0",
				"verb 1",
				"proto udp",
				"remote 192.0.2.1 443",
				"auth-user-pass " + openvpn.AuthConf,
				"pull-filter ignore \"auth-token\"",
				"key-direction 1",
				"reneg-sec 0",
				"remote-cert-tls server",
				"data-ciphers-fallback aes-256-gcm",
				"data-ciphers aes-256-gcm",
				"auth sha512",
				"tun-mtu-extra 32",
				"mssfix 1450",
				"explicit-exit-notify",
				"fast-io",
				"pull-filter ignore \"tun-ipv6\"",
				"pull-filter ignore \"route-ipv6\"",
				"pull-filter ignore \"ifconfig-ipv6\"",
				"<ca>",
				"-----BEGIN CERTIFICATE-----",
				caCertificate,
				"-----END CERTIFICATE-----",
				"</ca>",
				"<tls-crypt>",
				"-----BEGIN OpenVPN Static key V1-----",
				tlsCryptKey,
				"-----END OpenVPN Static key V1-----",
				"</tls-crypt>",
				"",
			},
		},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			lines := testCase.provider.OpenVPNConfig(testCase.connection,
				testCase.openvpnSettings, testCase.ipv6Supported)

			assert.Equal(t, testCase.lines, lines)
		})
	}
}
