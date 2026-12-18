package settings

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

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
			settings.PortForwardOnly = ptrTo(testCase.portForwardOnly)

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
