package settings

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type noopFilterChoicesGetter struct{}

func (noopFilterChoicesGetter) GetFilterChoices(string) models.FilterChoices {
	return models.FilterChoices{}
}

func Test_ServerSelection_setDefaults_mode(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		initial  ServerSelection
		expected string
	}{
		"empty_mode_set_to_random": {
			expected: "random",
		},
		"random_mode_kept": {
			initial:  ServerSelection{Mode: "random"},
			expected: "random",
		},
		"ordered_mode_kept": {
			initial:  ServerSelection{Mode: "ordered"},
			expected: "ordered",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testCase.initial.setDefaults(providers.Mullvad, false)

			assert.Equal(t, testCase.expected, testCase.initial.Mode)
		})
	}
}

func Test_ServerSelection_validate_mode(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		mode       string
		errMessage string
	}{
		"random": {
			mode: "random",
		},
		"ordered": {
			mode: "ordered",
		},
		"empty": {
			errMessage: "the selection mode specified is not valid",
		},
		"invalid": {
			mode:       "invalid",
			errMessage: "the selection mode specified is not valid",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			warner := NewMockWarner(ctrl)

			ss := ServerSelection{}.WithDefaults(providers.Mullvad)
			ss.Mode = testCase.mode

			err := ss.validate(providers.Mullvad, noopFilterChoicesGetter{}, warner)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_validateFeatureFilters(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		provider        string
		portForwardOnly bool
		errMessage      string
	}{
		"purevpn_port_forward_only": {
			provider:        providers.Purevpn,
			portForwardOnly: true,
		},
		"purevpn_no_port_forward_only": {
			provider: providers.Purevpn,
		},
		"private_internet_access_port_forward_only": {
			provider:        providers.PrivateInternetAccess,
			portForwardOnly: true,
		},
		"mullvad_port_forward_only": {
			provider:        providers.Mullvad,
			portForwardOnly: true,
			errMessage:      "port forwarding only filter is not supported",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settings := ServerSelection{}.WithDefaults(testCase.provider)
			settings.PortForwardOnly = new(testCase.portForwardOnly)

			err := validateFeatureFilters(settings, testCase.provider)
			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
		})
	}
}

func Test_validateServerFilters(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		input         ServerSelection
		provider      string
		filterChoices models.FilterChoices
		makeWarner    func(ctrl *gomock.Controller) *MockWarner
		errMessage    string
	}{
		"custom_without_hostname": {
			provider: providers.Custom,
			makeWarner: func(*gomock.Controller) *MockWarner {
				return nil
			},
		},
		"custom_with_one_hostname": {
			input:    ServerSelection{Hostnames: []string{"host.pvt.site"}},
			provider: providers.Custom,
			makeWarner: func(*gomock.Controller) *MockWarner {
				return nil
			},
		},
		"custom_with_two_hostnames": {
			input:    ServerSelection{Hostnames: []string{"first.pvt.site", "second.pvt.site"}},
			provider: providers.Custom,
			makeWarner: func(*gomock.Controller) *MockWarner {
				return nil
			},
			errMessage: "hostname is not valid: " +
				"2 hostnames specified instead of 0 or 1 for the custom provider",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			warner := testCase.makeWarner(ctrl)

			err := validateServerFilters(testCase.input, testCase.filterChoices,
				testCase.provider, warner)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func Test_ServerSelection_read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		environ  []string
		expected ServerSelection
	}{
		"no_filter": {
			expected: ServerSelection{VPN: vpn.OpenVPN},
		},
		"filter_values_without_spaces_around": {
			environ: []string{"SERVER_COUNTRIES=United States,Canada"},
			expected: ServerSelection{
				VPN:       vpn.OpenVPN,
				Countries: []string{"united states", "canada"},
			},
		},
		"filter_values_with_spaces_around": {
			environ: []string{
				"SERVER_COUNTRIES=United States, Canada",
				"SERVER_REGIONS= Europe , The Americas",
				"SERVER_CITIES=New York, Toronto",
				"ISP=M247, Datapacket ",
				"SERVER_HOSTNAMES=a.example.com, b.example.com",
				"SERVER_NAMES=CH#1, CH#2",
				"SERVER_CATEGORIES=P2P,  Standard VPN servers",
			},
			expected: ServerSelection{
				VPN:        vpn.OpenVPN,
				Countries:  []string{"united states", "canada"},
				Regions:    []string{"europe", "the americas"},
				Cities:     []string{"new york", "toronto"},
				ISPs:       []string{"m247", "datapacket"},
				Hostnames:  []string{"a.example.com", "b.example.com"},
				Names:      []string{"ch#1", "ch#2"},
				Categories: []string{"p2p", "standard vpn servers"},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{env.New(env.Settings{Environ: testCase.environ})},
			})

			var settings ServerSelection
			err := settings.read(settingsReader, providers.Nordvpn, vpn.OpenVPN)
			require.NoError(t, err)

			assert.Equal(t, testCase.expected, settings)
		})
	}
}
