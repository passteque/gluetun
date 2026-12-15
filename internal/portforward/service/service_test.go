package service

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Service_SetPortsForwarded(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// makeServices returns the service to run the method on, and the
		// service it is expected to be once the method returned.
		makeServices func(ctx context.Context, ctrl *gomock.Controller, portFilepath string) (
			service, expectedService *Service)
		ports      []uint16
		errMessage string
	}{
		"several_ports_without_redirection": {
			makeServices: func(ctx context.Context, ctrl *gomock.Controller, portFilepath string) (
				service, expectedService *Service,
			) {
				const unchangedUID, unchangedGID = -1, -1
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return("example [not supported]")
				portAllower := NewMockPortAllower(ctrl)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40000), "tun0").Return(nil)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40001), "tun0").Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("clearing port file " + portFilepath)
				logger.EXPECT().Info("ports forwarded are 40000 and 40001")
				logger.EXPECT().Info("writing port file " + portFilepath)
				settings := Settings{
					Filepath:       portFilepath,
					PortForwarder:  portForwarder,
					Interface:      "tun0",
					ListeningPorts: []uint16{0},
				}
				service = &Service{
					settings:    settings,
					portAllower: portAllower,
					logger:      logger,
					puid:        unchangedUID,
					pgid:        unchangedGID,
				}
				expectedService = &Service{
					internalToExternalPorts: map[uint16]uint16{40000: 40000, 40001: 40001},
					settings:                settings,
					portAllower:             portAllower,
					logger:                  logger,
					puid:                    unchangedUID,
					pgid:                    unchangedGID,
				}
				return service, expectedService
			},
			ports: []uint16{40000, 40001},
		},
		"as_many_ports_as_listening_ports": {
			makeServices: func(ctx context.Context, ctrl *gomock.Controller, portFilepath string) (
				service, expectedService *Service,
			) {
				const unchangedUID, unchangedGID = -1, -1
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return("example [not supported]")
				portAllower := NewMockPortAllower(ctrl)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40000), "tun0").Return(nil)
				portAllower.EXPECT().RedirectPort(ctx, "tun0", uint16(40000), uint16(6881)).Return(nil)
				portAllower.EXPECT().SetAllowedPort(ctx, uint16(40001), "tun0").Return(nil)
				portAllower.EXPECT().RedirectPort(ctx, "tun0", uint16(40001), uint16(6882)).Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("clearing port file " + portFilepath)
				logger.EXPECT().Info("ports forwarded are 40000 and 40001")
				logger.EXPECT().Info("writing port file " + portFilepath)
				settings := Settings{
					Filepath:       portFilepath,
					PortForwarder:  portForwarder,
					Interface:      "tun0",
					ListeningPorts: []uint16{6881, 6882},
				}
				service = &Service{
					settings:    settings,
					portAllower: portAllower,
					logger:      logger,
					puid:        unchangedUID,
					pgid:        unchangedGID,
				}
				expectedService = &Service{
					internalToExternalPorts: map[uint16]uint16{40000: 40000, 40001: 40001},
					settings:                settings,
					portAllower:             portAllower,
					logger:                  logger,
					puid:                    unchangedUID,
					pgid:                    unchangedGID,
				}
				return service, expectedService
			},
			ports: []uint16{40000, 40001},
		},
		"more_ports_than_listening_ports": {
			makeServices: func(_ context.Context, ctrl *gomock.Controller, portFilepath string) (
				service, expectedService *Service,
			) {
				const unchangedUID, unchangedGID = -1, -1
				portForwarder := NewMockPortForwarder(ctrl)
				portForwarder.EXPECT().Name().Return("example [not supported]")
				settings := Settings{
					Filepath:       portFilepath,
					PortForwarder:  portForwarder,
					Interface:      "tun0",
					ListeningPorts: []uint16{6881},
				}
				service = &Service{
					internalToExternalPorts: map[uint16]uint16{30000: 30000},
					settings:                settings,
					puid:                    unchangedUID,
					pgid:                    unchangedGID,
				}
				expectedService = &Service{
					internalToExternalPorts: map[uint16]uint16{30000: 30000},
					settings:                settings,
					puid:                    unchangedUID,
					pgid:                    unchangedGID,
				}
				return service, expectedService
			},
			ports:      []uint16{40000, 40001},
			errMessage: "cannot set 2 ports forwarded with only 1 listening ports",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()
			portFilepath := filepath.Join(t.TempDir(), "forwarded_port")

			service, expectedService := testCase.makeServices(ctx, ctrl, portFilepath)

			err := service.SetPortsForwarded(ctx, testCase.ports)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			assert.Equal(t, expectedService, service)
		})
	}
}
