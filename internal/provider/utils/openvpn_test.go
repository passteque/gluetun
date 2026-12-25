package utils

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

func Test_OpenVPNConfig(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		version      string
		fastIO       bool
		findLines    []string
		missingLines []string
	}{
		"openvpn_2.5_keeps_deprecated_options": {
			version:   openvpn.Openvpn25,
			fastIO:    true,
			findLines: []string{"persist-tun", "persist-key", "fast-io"},
		},
		"openvpn_2.7_drops_deprecated_options": {
			version:      openvpn.Openvpn27,
			fastIO:       true,
			findLines:    []string{"persist-tun"},
			missingLines: []string{"persist-key", "fast-io"},
		},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			providerSettings := OpenVPNProviderSettings{
				FastIO: testCase.fastIO,
			}
			openvpnSettings := settings.OpenVPN{
				Version:     testCase.version,
				ProcessUser: "nobody",
			}.WithDefaults(providers.Custom)
			connection := models.Connection{
				IP:       netip.AddrFrom4([4]byte{1, 2, 3, 4}),
				Port:     1194,
				Protocol: constants.UDP,
			}

			lines := OpenVPNConfig(providerSettings, connection, openvpnSettings, true)
			assert.Contains(t, lines, "auth-retry none")
			assert.NotContains(t, lines, "auth-retry nointeract")

			for _, line := range testCase.findLines {
				assert.Contains(t, lines, line)
			}
			for _, line := range testCase.missingLines {
				assert.NotContains(t, lines, line)
			}
		})
	}
}

func TestWrapOpenvpnCAs(t *testing.T) {
	t.Parallel()

	lines := WrapOpenvpnCAs([]string{"cert1", "cert2"})

	assert.Equal(t, []string{
		"<ca>",
		"-----BEGIN CERTIFICATE-----",
		"cert1",
		"-----END CERTIFICATE-----",
		"-----BEGIN CERTIFICATE-----",
		"cert2",
		"-----END CERTIFICATE-----",
		"</ca>",
	}, lines)
}

func TestWrapOpenvpnCA(t *testing.T) {
	t.Parallel()

	lines := WrapOpenvpnCA("cert1")

	assert.Equal(t, []string{
		"<ca>",
		"-----BEGIN CERTIFICATE-----",
		"cert1",
		"-----END CERTIFICATE-----",
		"</ca>",
	}, lines)
}
