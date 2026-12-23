package natpmp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

// firstInternalPort is where the VPN server delivers the traffic of the first
// port forwarded, the next ports using the internal ports following it.
// The firewall redirects each internal port to its public port, which is the one
// to listen on, so their values only matter in that the server accepts them:
// some refuse 0.
const firstInternalPort = 56789

// PortForwarder forwards ports from the VPN gateway using NAT-PMP, each for both
// TCP and UDP on the same public port. It works with any VPN service provider
// whose server answers NAT-PMP requests.
type PortForwarder struct {
	newClient func(vpnInterface string, logger Logger) gatewayClient
	newTimer  func(duration time.Duration) timer
	// connectionFailedHint is added to the error when the gateway does not
	// answer, if it is not empty.
	connectionFailedHint string
	state                forwardingState
}

// forwardingState is what port forwarding remembers between its calls.
type forwardingState struct {
	ports           []forwardedPort
	grantedLifetime time.Duration // shortest of the current mappings
}

type forwardedPort struct {
	internalPort uint16
	publicPort   uint16
	udpWarned    bool // the lack of UDP on the public port was logged as a warning
}

// NewPortForwarder creates a NAT-PMP port forwarder.
func NewPortForwarder(connectionFailedHint string) *PortForwarder {
	return &PortForwarder{
		connectionFailedHint: connectionFailedHint,
		newClient:            func(vpnInterface string, logger Logger) gatewayClient { return New(vpnInterface, logger) },
		newTimer: func(duration time.Duration) timer {
			return &timeTimer{timer: time.NewTimer(duration)}
		},
	}
}

// Name returns the name of the port forwarding implementation.
func (p *PortForwarder) Name() string {
	return constants.NATPMP
}

// PortForward obtains the ports wanted from the VPN gateway using NAT-PMP.
func (p *PortForwarder) PortForward(ctx context.Context, objects utils.PortForwardObjects) (
	internalToExternalPorts map[uint16]uint16, err error,
) {
	// Forgets any port forwarded before, so that it is no longer refreshed.
	p.state = forwardingState{}
	if objects.PortsCount == 0 {
		return nil, nil //nolint:nilnil // no port wanted is not an error
	}

	client := p.newClient(objects.Interface, objects.Logger)
	defer func() { _ = client.Close() }()

	_, externalIPv4Address, err := client.ExternalAddress(ctx, objects.Gateway)
	if err != nil {
		var connectionFailed *connectionFailedError
		if p.connectionFailedHint != "" && errors.As(err, &connectionFailed) {
			err = fmt.Errorf("%w - %s", err, p.connectionFailedHint)
		}
		return nil, fmt.Errorf("getting external IPv4 address: %w", err)
	}
	objects.Logger.Debug("gateway external IPv4 address is " + externalIPv4Address.String())

	state := forwardingState{
		ports:           make([]forwardedPort, 0, objects.PortsCount),
		grantedLifetime: math.MaxInt64,
	}
	internalToExternalPorts = make(map[uint16]uint16, objects.PortsCount)
	for i := range objects.PortsCount {
		internalPort := firstInternalPort + i

		// TCP first: its public port is then requested for UDP. Requested
		// separately, a server may give each protocol a different port.
		// Leaves the choice of the public port to the server,
		// see https://www.ietf.org/rfc/rfc6886.html#section-3.3
		const anyExternalPort = 0
		publicPort, tcpLifetime, err := addPortMapping(ctx, client, objects, "tcp", internalPort, anyExternalPort)
		if err != nil {
			return nil, fmt.Errorf("adding TCP port mapping %d/%d: %w", i+1, objects.PortsCount, err)
		}

		udpMapped, udpLifetime, err := mapUDP(ctx, client, objects, internalPort, publicPort)
		if err != nil {
			return nil, fmt.Errorf("forwarding over UDP %d/%d: %w", i+1, objects.PortsCount, err)
		}

		// UDP not mapped is not an error: the port is usable over TCP and an error
		// would draw another one. The port is often freed shortly after, so UDP is
		// retried at each refresh.
		port := forwardedPort{internalPort: internalPort, publicPort: publicPort}
		port.recordUDP(objects.Logger, udpMapped)
		state.ports = append(state.ports, port)
		state.grantedLifetime = min(state.grantedLifetime, tcpLifetime, udpLifetime)
		internalToExternalPorts[internalPort] = publicPort
	}
	p.state = state

	return internalToExternalPorts, nil
}

// KeepPortForward refreshes the port mappings until the context is canceled,
// or until a public port can no longer be kept.
func (p *PortForwarder) KeepPortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (err error) {
	if len(p.state.ports) == 0 { // no port wanted, so nothing to refresh
		<-ctx.Done()
		return ctx.Err()
	}

	client := p.newClient(objects.Interface, objects.Logger)
	defer func() { _ = client.Close() }()

	for {
		refreshTimer := p.newTimer(refreshDelay(p.state.grantedLifetime))
		select {
		case <-ctx.Done():
			refreshTimer.Stop()
			return ctx.Err()
		case <-refreshTimer.C():
		}

		err = p.refreshPortForward(ctx, client, objects)
		if err != nil {
			return fmt.Errorf("refreshing port mappings: %w", err)
		}
	}
}

// refreshDelay is the time to wait before refreshing the mappings: the refresh
// period, or less if the server granted them a shorter lifetime.
func refreshDelay(grantedLifetime time.Duration) time.Duration {
	const numerator, denominator = 3, 4
	beforeExpiry := grantedLifetime * numerator / denominator
	const refreshPeriod = 45 * time.Second
	// Limits the rate of requests to a server granting very short lifetimes.
	const minRefreshDelay = 5 * time.Second
	return min(refreshPeriod, max(beforeExpiry, minRefreshDelay))
}

func (p *PortForwarder) refreshPortForward(ctx context.Context, client gatewayClient,
	objects utils.PortForwardObjects,
) (err error) {
	grantedLifetime := time.Duration(math.MaxInt64)
	for i := range p.state.ports {
		port := &p.state.ports[i]
		publicPort, tcpLifetime, err := addPortMapping(ctx, client, objects, "tcp", port.internalPort, port.publicPort)
		if err != nil {
			return fmt.Errorf("adding TCP port mapping: %w", err)
		} else if publicPort != port.publicPort {
			return fmt.Errorf("%w: from %d to %d", utils.ErrPortForwardedChange, port.publicPort, publicPort)
		}

		udpMapped, udpLifetime, err := mapUDP(ctx, client, objects, port.internalPort, port.publicPort)
		if err != nil {
			return fmt.Errorf("forwarding over UDP: %w", err)
		}
		port.recordUDP(objects.Logger, udpMapped)
		if udpMapped {
			objects.Logger.Debug(fmt.Sprintf("port forwarded %d maintained", port.publicPort))
		}
		grantedLifetime = min(grantedLifetime, tcpLifetime, udpLifetime)
	}
	p.state.grantedLifetime = grantedLifetime
	return nil
}

// recordUDP records the outcome of mapping UDP on the public port. UDP missing
// on the public port is logged as a warning once, and again as information when
// it is back. UDP is retried with each refresh, so at the refresh delay, and never
// given up on: the port stays forwarded over TCP and a retry only adds up to
// three requests to the refresh.
func (f *forwardedPort) recordUDP(logger utils.Logger, udpMapped bool) {
	switch {
	case !udpMapped && !f.udpWarned:
		f.udpWarned = true
		logger.Warn(fmt.Sprintf("external port %d is not forwarded over UDP, "+
			"keeping it for TCP and retrying UDP at each refresh", f.publicPort))
	case !udpMapped:
		logger.Debug(fmt.Sprintf("external port %d is still not forwarded over UDP", f.publicPort))
	case f.udpWarned:
		f.udpWarned = false
		logger.Info(fmt.Sprintf("external port %d is now forwarded over UDP", f.publicPort))
	}
}

// mapUDP maps UDP on the public port given, and returns false if the server
// does not grant this public port. It also returns the lifetime granted.
func mapUDP(ctx context.Context, client gatewayClient, objects utils.PortForwardObjects,
	internalPort, publicPort uint16,
) (mapped bool, lifetime time.Duration, err error) {
	assigned, lifetime, err := addPortMapping(ctx, client, objects, "udp", internalPort, publicPort)
	if err != nil {
		return false, 0, fmt.Errorf("adding UDP port mapping: %w", err)
	} else if assigned == publicPort {
		return true, lifetime, nil
	}

	// A server can keep the public port of an existing mapping whatever is
	// requested, as hide.me does, so the mapping is deleted and requested again.
	err = deletePortMapping(ctx, client, objects.Gateway, "udp", internalPort)
	if err != nil {
		return false, 0, fmt.Errorf("deleting UDP port mapping: %w", err)
	}

	assigned, lifetime, err = addPortMapping(ctx, client, objects, "udp", internalPort, publicPort)
	if err != nil {
		return false, 0, fmt.Errorf("adding UDP port mapping: %w", err)
	}
	return assigned == publicPort, lifetime, nil
}

func addPortMapping(ctx context.Context, client gatewayClient, objects utils.PortForwardObjects,
	protocol string, internalPort, requestedExternalPort uint16,
) (assignedExternalPort uint16, assignedLifetime time.Duration, err error) {
	const mappingLifetime = 60 * time.Second
	// The client only accepts a response for the internal port requested.
	_, _, assignedExternalPort, assignedLifetime, err = client.AddPortMapping(
		ctx, objects.Gateway, protocol, internalPort, requestedExternalPort, mappingLifetime)
	if err != nil {
		return 0, 0, err
	}
	if assignedLifetime != mappingLifetime {
		objects.Logger.Debug(fmt.Sprintf("assigned %s port lifetime %s differs from requested lifetime %s",
			strings.ToUpper(protocol), assignedLifetime, mappingLifetime))
	}
	return assignedExternalPort, assignedLifetime, nil
}

func deletePortMapping(ctx context.Context, client gatewayClient,
	gateway netip.Addr, protocol string, internalPort uint16,
) (err error) {
	// A mapping is deleted by requesting it with a lifetime and external port of zero,
	// see https://www.ietf.org/rfc/rfc6886.html#section-3.4
	_, _, _, _, err = client.AddPortMapping(ctx, gateway, protocol, internalPort, 0, 0) //nolint:dogsled // only the error
	return err
}

// timeTimer is the [time.Timer] implementation of the [timer] interface.
type timeTimer struct {
	timer *time.Timer
}

func (t *timeTimer) C() <-chan time.Time { return t.timer.C }

func (t *timeTimer) Stop() { t.timer.Stop() }
