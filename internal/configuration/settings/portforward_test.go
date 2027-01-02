package settings

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/qdm12/gosettings/validate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_PortForwarding_Copy(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings PortForwarding
	}{
		"empty_settings": {},
		"all_fields_set": {
			settings: PortForwarding{
				Enabled:        ptrTo(true),
				Implementation: ptrTo(providers.Protonvpn),
				Filepath:       ptrTo("/tmp/gluetun/forwarded_port"),
				UpCommand:      ptrTo("echo up"),
				DownCommand:    ptrTo("echo down"),
				ListeningPorts: []uint16{8080, 8081},
				PortsCount:     2,
				Username:       "username",
				Password:       "password",
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			copied := testCase.settings.Copy()

			assert.Equal(t, testCase.settings, copied)
		})
	}
}

func Test_PortForwarding_OverrideWith(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings PortForwarding
		other    PortForwarding
		expected PortForwarding
	}{
		"empty_other_keeps_settings": {
			settings: PortForwarding{
				ListeningPorts: []uint16{8080, 8081},
				PortsCount:     2,
			},
			expected: PortForwarding{
				ListeningPorts: []uint16{8080, 8081},
				PortsCount:     2,
			},
		},
		"other_overrides_settings": {
			settings: PortForwarding{
				ListeningPorts: []uint16{8080},
				PortsCount:     1,
			},
			other: PortForwarding{
				ListeningPorts: []uint16{8080, 8081},
				PortsCount:     2,
			},
			expected: PortForwarding{
				ListeningPorts: []uint16{8080, 8081},
				PortsCount:     2,
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testCase.settings.OverrideWith(testCase.other)

			assert.Equal(t, testCase.expected, testCase.settings)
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

func Test_PortForwarding_Validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings    PortForwarding
		vpnProvider string
		errTarget   error
		errMessage  string
	}{
		"disabled": {
			settings: PortForwarding{
				Enabled: new(false),
			},
			vpnProvider: providers.Mullvad,
		},
		"vpn_provider_without_implementation": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new(""),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			},
			vpnProvider: providers.Mullvad,
			errTarget:   validate.ErrValueNotOneOf,
			errMessage: "port forwarding cannot be enabled: " +
				"value is not one of the possible choices: " +
				"mullvad must be one of natpmp, private internet access, privatevpn or protonvpn",
		},
		"custom_without_implementation": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new(""),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			},
			vpnProvider: providers.Custom,
			errTarget:   validate.ErrValueNotOneOf,
			errMessage: "port forwarding cannot be enabled: " +
				"value is not one of the possible choices: " +
				"custom must be one of natpmp, private internet access, privatevpn or protonvpn",
		},
		"unknown_implementation": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new("upnp"),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			},
			vpnProvider: providers.Custom,
			errTarget:   validate.ErrValueNotOneOf,
			errMessage: "port forwarding cannot be enabled: " +
				"value is not one of the possible choices: " +
				"upnp must be one of natpmp, private internet access, privatevpn or protonvpn",
		},
		"natpmp_with_another_vpn_provider": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new(constants.NATPMP),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			},
			vpnProvider: providers.Mullvad,
		},
		"natpmp_with_five_ports": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new(constants.NATPMP),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     5,
			},
			vpnProvider: providers.Custom,
		},
		"natpmp_with_six_ports": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new(constants.NATPMP),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     6,
			},
			vpnProvider: providers.Custom,
			errMessage:  "ports count too high: 6 > 5",
		},
		"private_internet_access_with_custom": {
			settings: PortForwarding{
				Enabled:        new(true),
				Implementation: new(providers.PrivateInternetAccess),
				Filepath:       new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
				Username:       "username",
				Password:       "password",
			},
			vpnProvider: providers.Custom,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := testCase.settings.Validate(testCase.vpnProvider)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			if testCase.errTarget != nil {
				assert.ErrorIs(t, err, testCase.errTarget)
			}
		})
	}
}

func Test_PortForwarding_read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		environ  []string
		expected PortForwarding
	}{
		"empty": {},
		"implementation": {
			environ: []string{"VPN_PORT_FORWARDING_IMPLEMENTATION=natpmp"},
			expected: PortForwarding{
				Implementation: new("natpmp"),
			},
		},
		"implementation_with_its_former_name": {
			environ: []string{"VPN_PORT_FORWARDING_PROVIDER=natpmp"},
			expected: PortForwarding{
				Implementation: new("natpmp"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{env.New(env.Settings{Environ: testCase.environ})},
			})

			var settings PortForwarding
			err := settings.read(settingsReader)

			require.NoError(t, err)
			assert.Equal(t, testCase.expected, settings)
		})
	}
}
