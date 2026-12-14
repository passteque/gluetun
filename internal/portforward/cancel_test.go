package portforward

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/portforward/service"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Stopping port forwarding, which the VPN does before it stops or restarts,
// must not wait for a server which does not answer.
func Test_Loop_UpdateWith_vpnDownWhileStarting(t *testing.T) {
	t.Parallel()
	// Created before the loop is stopped on cleanup, so it is checked after.
	ctrl := gomock.NewController(t)

	routing := NewMockRouting(ctrl)
	routing.EXPECT().VPNLocalGatewayIP("tun0").
		Return(netip.AddrFrom4([4]byte{10, 0, 0, 1}), nil).AnyTimes()
	routing.EXPECT().AssignedIP("tun0", netlink.FamilyV4).
		Return(netip.AddrFrom4([4]byte{10, 0, 0, 2}), nil).AnyTimes()
	logger := NewMockLogger(ctrl)
	logger.EXPECT().Info(gomock.Any()).AnyTimes()

	started := make(chan struct{}, 1)
	forwarder := NewMockPortForwarder(ctrl)
	forwarder.EXPECT().Name().Return("example").AnyTimes()
	// As against a silent server, it only returns once its context is canceled.
	forwarder.EXPECT().PortForward(gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, _ utils.PortForwardObjects) (map[uint16]uint16, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}).Times(2)

	loop := NewLoop(settings.PortForwarding{
		Enabled:        ptrTo(true),
		Filepath:       ptrTo(filepath.Join(t.TempDir(), "forwarded_port")),
		UpCommand:      ptrTo(""),
		DownCommand:    ptrTo(""),
		ListeningPorts: []uint16{0},
		PortsCount:     1,
	}, routing, nil, nil, nil, logger, nil, 0, 0)
	_, err := loop.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, loop.Stop()) })

	// The VPN is up, then goes down, twice over to check it keeps working.
	for range 2 {
		upResult := make(chan error, 1)
		go func() {
			upResult <- loop.UpdateWith(Settings{
				VPNIsUp: ptrTo(true),
				Service: service.Settings{PortForwarder: forwarder, Interface: "tun0"},
			})
		}()
		expectWait(t, started, "port forwarding to start")

		var downErr error
		down := make(chan struct{})
		go func() {
			downErr = loop.UpdateWith(Settings{VPNIsUp: ptrTo(false)})
			close(down)
		}()
		expectWait(t, down, "port forwarding to stop while the server is silent")

		require.NoError(t, downErr)
		require.ErrorIs(t, <-upResult, context.Canceled)
	}
}
