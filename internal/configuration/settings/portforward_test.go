package settings

import (
	"testing"

	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_PortForwarding_read_keepsCase(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		environ  []string
		expected PortForwarding
	}{
		"port_forwarding_keys": {
			environ: []string{
				"VPN_PORT_FORWARDING_STATUS_FILE=/Gluetun/Forwarded_Port",
				"VPN_PORT_FORWARDING_UP_COMMAND=/bin/Up {{PORTS}}",
				"VPN_PORT_FORWARDING_DOWN_COMMAND=/bin/Down {{PORTS}}",
				"VPN_PORT_FORWARDING_SERVER_NAME=Montreal427",
				"VPN_PORT_FORWARDING_USERNAME=P1234567",
				"VPN_PORT_FORWARDING_PASSWORD=MixedCasePassword",
			},
			expected: PortForwarding{
				Filepath:    ptrTo("/Gluetun/Forwarded_Port"),
				UpCommand:   ptrTo("/bin/Up {{PORTS}}"),
				DownCommand: ptrTo("/bin/Down {{PORTS}}"),
				ServerName:  "Montreal427",
				Username:    "P1234567",
				Password:    "MixedCasePassword",
			},
		},
		"openvpn_credentials_fallback": {
			environ: []string{
				"OPENVPN_USER=P1234567",
				"OPENVPN_PASSWORD=MixedCasePassword",
			},
			expected: PortForwarding{
				Username: "P1234567",
				Password: "MixedCasePassword",
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := reader.New(reader.Settings{
				Sources: []reader.Source{env.New(env.Settings{Environ: testCase.environ})},
			})

			var settings PortForwarding
			err := settings.read(r)
			require.NoError(t, err)

			assert.Equal(t, testCase.expected.Filepath, settings.Filepath)
			assert.Equal(t, testCase.expected.UpCommand, settings.UpCommand)
			assert.Equal(t, testCase.expected.DownCommand, settings.DownCommand)
			assert.Equal(t, testCase.expected.ServerName, settings.ServerName)
			assert.Equal(t, testCase.expected.Username, settings.Username)
			assert.Equal(t, testCase.expected.Password, settings.Password)
		})
	}
}

func Test_PortForwarding_String(t *testing.T) {
	t.Parallel()

	settings := PortForwarding{
		Enabled: ptrTo(false),
	}

	s := settings.String()

	assert.Empty(t, s)
}
