package protonvpn

import (
	"net/netip"
	"strings"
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

	for _, protocol := range [...]string{constants.TCP, constants.UDP} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()

			provider := &Provider{}
			openvpnSettings := settings.OpenVPN{User: new("user")}.WithDefaults(providers.Protonvpn)
			connection := models.Connection{IP: netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: protocol}
			lines := provider.OpenVPNConfig(connection, openvpnSettings, false)

			var authRetryLines []string
			for _, line := range lines {
				fields := strings.Fields(line)
				if len(fields) > 0 && fields[0] == "auth-retry" {
					authRetryLines = append(authRetryLines, line)
				}
			}
			assert.Equal(t, []string{"auth-retry none"}, authRetryLines)
			assert.Contains(t, lines, "remote 192.0.2.1 443")
			assert.Contains(t, lines, "auth-user-pass "+openvpn.AuthConf)
		})
	}
}
