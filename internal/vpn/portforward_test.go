package vpn

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/provider/custom"
	"github.com/qdm12/gluetun/internal/provider/privateinternetaccess"
	"github.com/qdm12/gluetun/internal/provider/protonvpn"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_getPortForwarder(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		provider       Provider
		makeProviders  func(ctrl *gomock.Controller) Providers
		implementation string
		// name ends with [not supported] if no port forwarding code is used,
		// in which case ports can be set by hand.
		name string
	}{
		"custom_without_implementation": {
			provider: &custom.Provider{},
			makeProviders: func(_ *gomock.Controller) Providers {
				return nil
			},
			name: "custom [not supported]",
		},
		"provider_own_code": {
			provider: &protonvpn.Provider{},
			makeProviders: func(_ *gomock.Controller) Providers {
				return nil
			},
			name: "protonvpn",
		},
		"natpmp": {
			provider: &custom.Provider{},
			makeProviders: func(_ *gomock.Controller) Providers {
				return nil
			},
			implementation: constants.NATPMP,
			name:           "natpmp",
		},
		"provider_code_by_name": {
			provider: &custom.Provider{},
			makeProviders: func(ctrl *gomock.Controller) Providers {
				allProviders := NewMockProviders(ctrl)
				allProviders.EXPECT().Get(providers.PrivateInternetAccess).Return(&privateinternetaccess.Provider{})
				return allProviders
			},
			implementation: providers.PrivateInternetAccess,
			name:           "private internet access",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			allProviders := testCase.makeProviders(ctrl)

			portForwarder := getPortForwarder(testCase.provider, allProviders, testCase.implementation)

			assert.Equal(t, testCase.name, portForwarder.Name())
		})
	}
}
