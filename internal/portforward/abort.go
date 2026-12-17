package portforward

import (
	"context"
	"errors"

	"github.com/qdm12/gluetun/internal/portforward/service"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

// errAbortedVPNDown is the cause given to a first port forward interrupted
// because the VPN went down, and the answer given back to the update which
// interrupted it.
var errAbortedVPNDown = errors.New("port forwarding interrupted, the VPN is down")

// abortOnVPNDown interrupts the first port forward made by the port forwarder it
// wraps, as soon as the context it holds is canceled by [Loop.UpdateWith] telling
// the VPN is down. Waiting for a gateway which does not answer takes minutes, and
// the run loop takes no update before the service it starts has been started.
type abortOnVPNDown struct {
	portForwarder service.PortForwarder
	// vpnDown is given to the wrapper instead of using the context of the call,
	// because [service.PortForwarder.PortForward] takes the context of the
	// service's choosing and no argument telling which call it is.
	vpnDown context.Context //nolint:containedctx // canceled by another goroutine
}

func (a abortOnVPNDown) Name() string {
	return a.portForwarder.Name()
}

func (a abortOnVPNDown) PortForward(ctx context.Context, objects utils.PortForwardObjects) (
	internalToExternalPorts map[uint16]uint16, err error,
) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(a.vpnDown, func() { cancel(errAbortedVPNDown) })
	defer stop()

	return a.portForwarder.PortForward(ctx, objects)
}

// KeepPortForward is given through untouched: the port is kept by a goroutine of
// the service, which the run loop stops with [Loop.stopPreviousService].
func (a abortOnVPNDown) KeepPortForward(ctx context.Context, objects utils.PortForwardObjects) (err error) {
	return a.portForwarder.KeepPortForward(ctx, objects)
}
