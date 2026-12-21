package settings

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/stretchr/testify/assert"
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
				Provider:       ptrTo(providers.Protonvpn),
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
