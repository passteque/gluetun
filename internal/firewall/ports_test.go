package firewall

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Config_RemoveAllowedPort(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		port              uint16
		intf              string
		enabled           bool
		allowedInputPorts map[uint16]map[string]struct{}
		makeLogger        func(ctrl *gomock.Controller) Logger
		expectedPorts     map[uint16]map[string]struct{}
	}{
		"port_zero": {
			port:              0,
			intf:              "tun0",
			allowedInputPorts: map[uint16]map[string]struct{}{},
			makeLogger:        func(_ *gomock.Controller) Logger { return nil },
			expectedPorts:     map[uint16]map[string]struct{}{},
		},
		"disabled_keeps_other_interface": {
			port: 8080,
			intf: "tun0",
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}, "tun0": {}},
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating allowed ports internal list")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}},
			},
		},
		"disabled_last_interface": {
			port: 8080,
			intf: "tun0",
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"tun0": {}},
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating allowed ports internal list")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{},
		},
		"enabled_not_allowed_on_interface": {
			port:    8080,
			intf:    "tun0",
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}},
			},
			makeLogger: func(_ *gomock.Controller) Logger { return nil },
			expectedPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			logger := testCase.makeLogger(ctrl)
			config := &Config{
				enabled:           testCase.enabled,
				logger:            logger,
				allowedInputPorts: testCase.allowedInputPorts,
			}

			err := config.RemoveAllowedPort(t.Context(), testCase.port, testCase.intf)

			require.NoError(t, err)
			assert.Equal(t, testCase.expectedPorts, config.allowedInputPorts)
		})
	}
}
