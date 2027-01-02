package service

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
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
		"private_internet_access_without_server_name_and_hostname": {
			settings: func(ctrl *gomock.Controller) Settings {
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return(providers.PrivateInternetAccess)
				return Settings{
					PortForwarder:  portForwarder,
					Filepath:       "/tmp/gluetun/forwarded_port",
					Interface:      "tun0",
					Username:       "user",
					Password:       "password",
					PortsCount:     1,
					ListeningPorts: []uint16{0},
				}
			},
			forStartup: true,
		},
		"private_internet_access_without_username": {
			settings: func(ctrl *gomock.Controller) Settings {
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return(providers.PrivateInternetAccess)
				return Settings{
					PortForwarder:  portForwarder,
					Filepath:       "/tmp/gluetun/forwarded_port",
					Interface:      "tun0",
					Password:       "password",
					PortsCount:     1,
					ListeningPorts: []uint16{0},
				}
			},
			forStartup: true,
			errMessage: "username not set",
		},
		"natpmp_with_five_ports": {
			settings: func(ctrl *gomock.Controller) Settings {
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return(constants.NATPMP)
				return Settings{
					PortForwarder:  portForwarder,
					Filepath:       "/tmp/gluetun/forwarded_port",
					Interface:      "tun0",
					PortsCount:     5,
					ListeningPorts: []uint16{0},
				}
			},
			forStartup: true,
		},
		"natpmp_with_six_ports": {
			settings: func(ctrl *gomock.Controller) Settings {
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return(constants.NATPMP)
				return Settings{
					PortForwarder:  portForwarder,
					Filepath:       "/tmp/gluetun/forwarded_port",
					Interface:      "tun0",
					PortsCount:     6,
					ListeningPorts: []uint16{0},
				}
			},
			forStartup: true,
			errMessage: "ports count too high: 6 > 5",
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
