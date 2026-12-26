package portforward

import (
	"context"
	"sync"

	"github.com/qdm12/gluetun/internal/portforward/service"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

// vpnDownSignal gives a context canceled as soon as the VPN is reported down.
// The run loop only takes that update once it is done starting the current
// service, which can take minutes against a server which does not answer.
// Its zero value is ready to use.
type vpnDownSignal struct {
	mutex  sync.Mutex
	ctx    context.Context //nolint:containedctx // shared by goroutines, canceled from another call
	cancel context.CancelFunc
}

// record takes note of the VPN state of an update, which can be nil.
func (s *vpnDownSignal) record(vpnIsUp *bool) {
	if vpnIsUp == nil {
		return
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.ctx == nil || (*vpnIsUp && s.ctx.Err() != nil) {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	if !*vpnIsUp {
		s.cancel()
	}
}

func (s *vpnDownSignal) context() context.Context {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	return s.ctx
}

// cancelablePortForwarder cancels the first port forwarding attempt once the
// VPN is going down. Only that attempt is canceled: the firewall changes and
// the up command following it are not interrupted.
type cancelablePortForwarder struct {
	portForwarder service.PortForwarder
	vpnContext    context.Context //nolint:containedctx // [service.PortForwarder.PortForward] cannot take it
}

func (c cancelablePortForwarder) Name() string {
	return c.portForwarder.Name()
}

func (c cancelablePortForwarder) PortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (internalToExternalPorts map[uint16]uint16, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.vpnContext, cancel)
	defer stop()
	return c.portForwarder.PortForward(ctx, objects)
}

func (c cancelablePortForwarder) KeepPortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (err error) {
	return c.portForwarder.KeepPortForward(ctx, objects)
}
