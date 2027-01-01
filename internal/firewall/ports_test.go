package firewall

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Config_RemoveAllowedPort(t *testing.T) {
	t.Parallel()

	errTest := errors.New("test error")

	testCases := map[string]struct {
		port              uint16
		intf              string
		enabled           bool
		allowedInputPorts map[uint16]map[string]struct{}
		newMocks          func(ctx context.Context, ctrl *gomock.Controller) (firewallImpl, Logger)
		expectedPorts     map[uint16]map[string]struct{}
		errWrapped        error
		errMessage        string
	}{
		"disabled_keeps_other_interface": {
			port: 8080,
			intf: "tun0",
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}, "tun0": {}},
			},
			newMocks: func(_ context.Context, ctrl *gomock.Controller) (firewallImpl, Logger) {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating allowed ports internal list")
				return nil, logger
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
			newMocks: func(_ context.Context, ctrl *gomock.Controller) (firewallImpl, Logger) {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating allowed ports internal list")
				return nil, logger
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
			newMocks: func(context.Context, *gomock.Controller) (firewallImpl, Logger) {
				return nil, nil
			},
			expectedPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}},
			},
		},
		"enabled_keeps_other_interface": {
			port:    8080,
			intf:    "tun0",
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}, "tun0": {}},
			},
			newMocks: func(ctx context.Context, ctrl *gomock.Controller) (firewallImpl, Logger) {
				impl := NewMockfirewallImpl(ctrl)
				logger := NewMockLogger(ctrl)
				gomock.InOrder(
					logger.EXPECT().Info("removing allowed port 8080 through interface tun0..."),
					impl.EXPECT().AcceptInputToPort(ctx, "tun0", uint16(8080), true).Return(nil),
				)
				return impl, logger
			},
			expectedPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}},
			},
		},
		"enabled_last_interface": {
			port:    8080,
			intf:    "tun0",
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"tun0": {}},
			},
			newMocks: func(ctx context.Context, ctrl *gomock.Controller) (firewallImpl, Logger) {
				impl := NewMockfirewallImpl(ctrl)
				logger := NewMockLogger(ctrl)
				gomock.InOrder(
					logger.EXPECT().Info("removing allowed port 8080 through interface tun0..."),
					impl.EXPECT().AcceptInputToPort(ctx, "tun0", uint16(8080), true).Return(nil),
				)
				return impl, logger
			},
			expectedPorts: map[uint16]map[string]struct{}{},
		},
		"enabled_error": {
			port:    8080,
			intf:    "tun0",
			enabled: true,
			allowedInputPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}, "tun0": {}},
			},
			newMocks: func(ctx context.Context, ctrl *gomock.Controller) (firewallImpl, Logger) {
				impl := NewMockfirewallImpl(ctrl)
				logger := NewMockLogger(ctrl)
				gomock.InOrder(
					logger.EXPECT().Info("removing allowed port 8080 through interface tun0..."),
					impl.EXPECT().AcceptInputToPort(ctx, "tun0", uint16(8080), true).Return(errTest),
				)
				return impl, logger
			},
			expectedPorts: map[uint16]map[string]struct{}{
				8080: {"eth0": {}, "tun0": {}},
			},
			errWrapped: errTest,
			errMessage: "removing allowed port 8080 on interface tun0: test error",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			impl, logger := testCase.newMocks(t.Context(), ctrl)
			config := &Config{
				enabled:           testCase.enabled,
				logger:            logger,
				impl:              impl,
				allowedInputPorts: testCase.allowedInputPorts,
			}

			err := config.RemoveAllowedPort(t.Context(), testCase.port, testCase.intf)

			assert.ErrorIs(t, err, testCase.errWrapped)
			if testCase.errWrapped != nil {
				assert.EqualError(t, err, testCase.errMessage)
			}
			expectedConfig := &Config{
				enabled:           testCase.enabled,
				logger:            logger,
				impl:              impl,
				allowedInputPorts: testCase.expectedPorts,
			}
			assert.Equal(t, expectedConfig, config)
		})
	}
}
