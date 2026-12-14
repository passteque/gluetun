package service

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Service_SetPortsForwarded_morePortsThanListeningPorts(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)

	portForwarder := NewMockPortForwarder(ctrl)
	portForwarder.EXPECT().Name().Return("example [not supported]")
	logger := NewMockLogger(ctrl)
	logger.EXPECT().Info(gomock.Any()).AnyTimes()

	enabled := false
	service := &Service{
		settings: Settings{
			Enabled:        &enabled,
			Filepath:       filepath.Join(t.TempDir(), "forwarded_port"),
			PortForwarder:  portForwarder,
			ListeningPorts: []uint16{6881},
		},
		// Nothing is expected of it: the firewall must not be changed.
		portAllower: NewMockPortAllower(ctrl),
		logger:      logger,
	}

	err := service.SetPortsForwarded(context.Background(), []uint16{40000, 40001})

	assert.EqualError(t, err, "cannot set 2 ports forwarded with only 1 listening ports")
}
