package firewall

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Config_RemoveAllowedPort(t *testing.T) {
	t.Parallel()

	const port = uint16(8080)
	errTest := errors.New("test error")

	testCases := map[string]struct {
		enabled           bool
		allowedInputPorts map[uint16]map[string]struct{}
		newImpl           func(ctrl *gomock.Controller) *MockfirewallImpl
		newLogger         func(ctrl *gomock.Controller) *MockLogger
		expectedPorts     map[uint16]map[string]struct{}
		errWrapped        error
		errMessage        string
	}{
		"disabled_keeps_other_interface": {
			allowedInputPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}, "tun0": {}},
			},
			newImpl: NewMockfirewallImpl,
			newLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating allowed ports internal list")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}},
			},
		},
		"disabled_last_interface": {
			allowedInputPorts: map[uint16]map[string]struct{}{
				port: {"tun0": {}},
			},
			newImpl: NewMockfirewallImpl,
			newLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating allowed ports internal list")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{},
		},
		"enabled_not_allowed_on_interface": {
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}},
			},
			newImpl:   NewMockfirewallImpl,
			newLogger: NewMockLogger,
			expectedPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}},
			},
		},
		"enabled_keeps_other_interface": {
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}, "tun0": {}},
			},
			newImpl: func(ctrl *gomock.Controller) *MockfirewallImpl {
				impl := NewMockfirewallImpl(ctrl)
				impl.EXPECT().AcceptInputToPort(gomock.Any(), "tun0", port, true).Return(nil)
				return impl
			},
			newLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("removing allowed port 8080 through interface tun0...")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}},
			},
		},
		"enabled_last_interface": {
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				port: {"tun0": {}},
			},
			newImpl: func(ctrl *gomock.Controller) *MockfirewallImpl {
				impl := NewMockfirewallImpl(ctrl)
				impl.EXPECT().AcceptInputToPort(gomock.Any(), "tun0", port, true).Return(nil)
				return impl
			},
			newLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("removing allowed port 8080 through interface tun0...")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{},
		},
		"enabled_error": {
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}, "tun0": {}},
			},
			newImpl: func(ctrl *gomock.Controller) *MockfirewallImpl {
				impl := NewMockfirewallImpl(ctrl)
				impl.EXPECT().AcceptInputToPort(gomock.Any(), "tun0", port, true).Return(errTest)
				return impl
			},
			newLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("removing allowed port 8080 through interface tun0...")
				return logger
			},
			expectedPorts: map[uint16]map[string]struct{}{
				port: {"eth0": {}, "tun0": {}},
			},
			errWrapped: errTest,
			errMessage: "removing allowed port 8080 on interface tun0: test error",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			config := &Config{
				enabled:           testCase.enabled,
				logger:            testCase.newLogger(ctrl),
				impl:              testCase.newImpl(ctrl),
				allowedInputPorts: testCase.allowedInputPorts,
			}

			err := config.RemoveAllowedPort(t.Context(), port, "tun0")

			assert.ErrorIs(t, err, testCase.errWrapped)
			if testCase.errWrapped != nil {
				assert.EqualError(t, err, testCase.errMessage)
			}
			assert.Equal(t, testCase.expectedPorts, config.allowedInputPorts)
		})
	}
}
