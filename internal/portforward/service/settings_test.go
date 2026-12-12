package service

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Settings_Validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings   func(ctrl *gomock.Controller) Settings
		forStartup bool
		errMessage string
	}{
		"private_internet_access_without_hostname": {
			settings: func(ctrl *gomock.Controller) Settings {
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return(providers.PrivateInternetAccess)
				return Settings{
					PortForwarder: portForwarder,
					Filepath:      "/tmp/gluetun/forwarded_port",
					Interface:     "tun0",
					ServerName:    "Server-12871-11a",
					Username:      "user",
					Password:      "password",
					PortsCount:    1,
				}
			},
			forStartup: true,
			errMessage: "hostname not set",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			settings := testCase.settings(ctrl)

			err := settings.Validate(testCase.forStartup)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, testCase.errMessage)
		})
	}
}
