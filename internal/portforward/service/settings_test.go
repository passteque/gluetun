package service

import (
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

// The custom provider has no server hostname, so it must not be required.
func Test_Settings_Validate_privateInternetAccessWithoutHostname(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)

	portForwarder := NewMockPortForwarder(ctrl)
	portForwarder.EXPECT().Name().Return(providers.PrivateInternetAccess).AnyTimes()
	enabled := true
	settings := Settings{
		Enabled:        &enabled,
		PortForwarder:  portForwarder,
		Filepath:       "/tmp/gluetun/forwarded_port",
		Interface:      "tun0",
		ServerName:     "Server-12704-0a",
		PortsCount:     1,
		ListeningPorts: []uint16{0},
		Username:       "user",
		Password:       "password",
	}

	err := settings.Validate(true)

	assert.NoError(t, err)
}
