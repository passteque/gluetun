package firewall

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	gomock "go.uber.org/mock/gomock"
)

func Test_Config_RedirectPort(t *testing.T) {
	t.Parallel()

	errTest := errors.New("test error")

	testCases := map[string]struct {
		makeFirewall    func(ctrl *gomock.Controller, ctx context.Context) *MockfirewallImpl
		redirections    portRedirections
		interfaceName   string
		sourcePort      uint16
		destinationPort uint16
		expectedConfig  *Config
		expectedErr     error
	}{
		"zero_destination_port_without_existing_redirection": {
			makeFirewall: func(_ *gomock.Controller, _ context.Context) *MockfirewallImpl {
				return nil
			},
			interfaceName:  "tun0",
			sourcePort:     1234,
			expectedConfig: &Config{enabled: true},
		},
		"zero_destination_port_with_existing_redirection": {
			makeFirewall: func(ctrl *gomock.Controller, ctx context.Context) *MockfirewallImpl {
				firewall := NewMockfirewallImpl(ctrl)
				const remove = true
				firewall.EXPECT().RedirectPort(ctx, "tun0", uint16(1234), uint16(8000), remove).Return(nil)
				return firewall
			},
			redirections: portRedirections{
				{interfaceName: "tun0", sourcePort: 1234, destinationPort: 8000},
			},
			interfaceName:  "tun0",
			sourcePort:     1234,
			expectedConfig: &Config{enabled: true, portRedirections: portRedirections{}},
		},
		"removal_error": {
			makeFirewall: func(ctrl *gomock.Controller, ctx context.Context) *MockfirewallImpl {
				firewall := NewMockfirewallImpl(ctrl)
				const remove = true
				firewall.EXPECT().RedirectPort(ctx, "tun0", uint16(1234), uint16(8000), remove).Return(errTest)
				return firewall
			},
			redirections: portRedirections{
				{interfaceName: "tun0", sourcePort: 1234, destinationPort: 8000},
			},
			interfaceName: "tun0",
			sourcePort:    1234,
			expectedConfig: &Config{enabled: true, portRedirections: portRedirections{
				{interfaceName: "tun0", sourcePort: 1234, destinationPort: 8000},
			}},
			expectedErr: errTest,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			firewall := testCase.makeFirewall(ctrl, ctx)
			config := &Config{
				enabled:          true,
				impl:             firewall,
				portRedirections: testCase.redirections,
			}
			testCase.expectedConfig.impl = firewall

			err := config.RedirectPort(ctx, testCase.interfaceName,
				testCase.sourcePort, testCase.destinationPort)

			assert.ErrorIs(t, err, testCase.expectedErr)
			assert.Equal(t, testCase.expectedConfig, config)
		})
	}
}
