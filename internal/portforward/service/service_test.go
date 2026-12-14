package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Service_SetPortsForwarded(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		listeningPorts          []uint16
		internalToExternalPorts map[uint16]uint16
		ports                   []uint16
		makePortAllower         func(ctx context.Context, ctrl *gomock.Controller) *MockPortAllower
		makeLogger              func(ctrl *gomock.Controller, portFilepath string) *MockLogger
		expectedPorts           []uint16
		errMessage              string
	}{
		"several_ports_without_redirection": {
			listeningPorts: []uint16{0},
			ports:          []uint16{40000, 40001},
			makePortAllower: func(ctx context.Context, ctrl *gomock.Controller) *MockPortAllower {
				portAllower := NewMockPortAllower(ctrl)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40000), "tun0").Return(nil)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40001), "tun0").Return(nil)
				return portAllower
			},
			makeLogger: func(ctrl *gomock.Controller, portFilepath string) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("clearing port file " + portFilepath)
				logger.EXPECT().Info("ports forwarded are 40000 and 40001")
				logger.EXPECT().Info("writing port file " + portFilepath)
				return logger
			},
			expectedPorts: []uint16{40000, 40001},
		},
		"as_many_ports_as_listening_ports": {
			listeningPorts: []uint16{6881, 6882},
			ports:          []uint16{40000, 40001},
			makePortAllower: func(ctx context.Context, ctrl *gomock.Controller) *MockPortAllower {
				portAllower := NewMockPortAllower(ctrl)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40000), "tun0").Return(nil)
				portAllower.EXPECT().RedirectPort(ctx, "tun0", uint16(40000), uint16(6881)).Return(nil)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40001), "tun0").Return(nil)
				portAllower.EXPECT().RedirectPort(ctx, "tun0", uint16(40001), uint16(6882)).Return(nil)
				return portAllower
			},
			makeLogger: func(ctrl *gomock.Controller, portFilepath string) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("clearing port file " + portFilepath)
				logger.EXPECT().Info("ports forwarded are 40000 and 40001")
				logger.EXPECT().Info("writing port file " + portFilepath)
				return logger
			},
			expectedPorts: []uint16{40000, 40001},
		},
		"more_ports_than_listening_ports": {
			listeningPorts:          []uint16{6881},
			internalToExternalPorts: map[uint16]uint16{30000: 30000},
			ports:                   []uint16{40000, 40001},
			expectedPorts:           []uint16{30000},
			errMessage:              "cannot set 2 ports forwarded with only 1 listening ports",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()
			portFilepath := filepath.Join(t.TempDir(), "forwarded_port")

			portForwarder := NewMockPortForwarder(ctrl)
			portForwarder.EXPECT().Name().Return("example [not supported]")
			var portAllower PortAllower
			if testCase.makePortAllower != nil {
				portAllower = testCase.makePortAllower(ctx, ctrl)
			}
			var logger Logger
			if testCase.makeLogger != nil {
				logger = testCase.makeLogger(ctrl, portFilepath)
			}

			settings := Settings{
				Filepath:       portFilepath,
				PortForwarder:  portForwarder,
				Interface:      "tun0",
				ListeningPorts: testCase.listeningPorts,
			}
			service := New(settings, nil, nil, portAllower, logger, nil,
				os.Getuid(), os.Getgid())
			service.internalToExternalPorts = testCase.internalToExternalPorts

			err := service.SetPortsForwarded(ctx, testCase.ports)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			assert.Equal(t, testCase.expectedPorts, service.GetPortsForwarded())
		})
	}
}
