package settings

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/stretchr/testify/assert"
)

func Test_OpenVPNSelection_validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		provider   string
		protocol   string
		customPort uint16
		errMessage string
	}{
		"purevpn_udp_no_custom_port": {
			provider: providers.Purevpn,
		},
		"purevpn_tcp_no_custom_port": {
			provider: providers.Purevpn,
			protocol: constants.TCP,
		},
		// PureVPN server ports depend on the servers data, so any port is
		// accepted and servers not supporting it are filtered out.
		"purevpn_udp_custom_port_15021": {
			provider:   providers.Purevpn,
			customPort: 15021,
		},
		"purevpn_udp_custom_port_5565": {
			provider:   providers.Purevpn,
			customPort: 5565,
		},
		"purevpn_tcp_custom_port_8080": {
			provider:   providers.Purevpn,
			protocol:   constants.TCP,
			customPort: 8080,
		},
		// NordVPN is progressively converting its servers,
		// both the legacy and new ports are available.
		"nordvpn_udp_no_custom_port": {
			provider: providers.Nordvpn,
		},
		"nordvpn_tcp_no_custom_port": {
			provider: providers.Nordvpn,
			protocol: constants.TCP,
		},
		"nordvpn_udp_custom_port_53": {
			provider:   providers.Nordvpn,
			customPort: 53,
		},
		"nordvpn_udp_custom_port_1194": {
			provider:   providers.Nordvpn,
			customPort: 1194,
		},
		"nordvpn_udp_custom_port_443": {
			provider:   providers.Nordvpn,
			customPort: 443,
			errMessage: "custom endpoint port is not allowed",
		},
		"nordvpn_tcp_custom_port_80": {
			provider:   providers.Nordvpn,
			protocol:   constants.TCP,
			customPort: 80,
		},
		"nordvpn_tcp_custom_port_443": {
			provider:   providers.Nordvpn,
			protocol:   constants.TCP,
			customPort: 443,
		},
		"nordvpn_udp_custom_port_1231": {
			provider:   providers.Nordvpn,
			customPort: 1231,
		},
		"nordvpn_tcp_custom_port_1234": {
			provider:   providers.Nordvpn,
			protocol:   constants.TCP,
			customPort: 1234,
		},
		"nordvpn_tcp_custom_port_8443": {
			provider:   providers.Nordvpn,
			protocol:   constants.TCP,
			customPort: 8443,
			errMessage: "custom endpoint port is not allowed",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			selection := OpenVPNSelection{}
			selection.setDefaults()
			if testCase.protocol != "" {
				selection.Protocol = testCase.protocol
			}
			selection.CustomPort = ptrTo(testCase.customPort)

			err := selection.validate(testCase.provider)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
		})
	}
}
