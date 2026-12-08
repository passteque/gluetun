package service

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

func (s *Service) Start(ctx context.Context) (runError <-chan error, err error) {
	s.startStopMutex.Lock()
	defer s.startStopMutex.Unlock()

	if !*s.settings.Enabled {
		return nil, nil //nolint:nilnil
	}

	s.logger.Info("starting")

	gateway, err := s.routing.VPNLocalGatewayIP(s.settings.Interface)
	if err != nil {
		return nil, fmt.Errorf("getting VPN local gateway IP: %w", err)
	}

	family := netlink.FamilyV4
	if gateway.Is6() {
		family = netlink.FamilyV6
	}
	internalIP, err := s.routing.AssignedIP(s.settings.Interface, family)
	if err != nil {
		return nil, fmt.Errorf("getting VPN assigned IP address: %w", err)
	}

	obj := utils.PortForwardObjects{
		Logger:         s.logger,
		Gateway:        gateway,
		InternalIP:     internalIP,
		Client:         s.client,
		ServerName:     s.settings.ServerName,
		CanPortForward: s.settings.CanPortForward,
		Username:       s.settings.Username,
		Password:       s.settings.Password,
		PortsCount:     s.settings.PortsCount,
	}
	internalToExternalPorts, err := s.settings.PortForwarder.PortForward(ctx, obj)
	if err != nil {
		return nil, fmt.Errorf("port forwarding for the first time: %w", err)
	}

	s.portMutex.Lock()
	defer s.portMutex.Unlock()

	err = s.onNewPorts(ctx, internalToExternalPorts)
	if err != nil {
		return nil, err
	}

	keepPortCtx, keepPortCancel := context.WithCancel(context.Background())
	s.keepPortCancel = keepPortCancel
	runErrorCh := make(chan error)
	keepPortDoneCh := make(chan struct{})
	s.keepPortDoneCh = keepPortDoneCh

	readyCh := make(chan struct{})
	go func(ctx context.Context, portForwarder PortForwarder,
		obj utils.PortForwardObjects, readyCh chan<- struct{},
		runError chan<- error, doneCh chan<- struct{},
	) {
		close(readyCh)
		err := portForwarder.KeepPortForward(ctx, obj)
		crashed := ctx.Err() == nil
		// The done channel is closed without waiting for the start stop mutex.
		// Stop holds that mutex for the whole of its call and waits on the channel
		// while holding it: closing it once the mutex is taken would leave Stop
		// waiting for a goroutine waiting for the mutex it holds itself, and the
		// service could never be stopped. From here on the goroutine only reaches
		// the service through the mutexes Stop holds, and gives up on its own
		// cleanup once Stop has canceled the context, so the service is cleaned up
		// exactly once, by whoever holds the mutex. Closing the channel before the
		// report is handed over below also tells the port forwarding loop, which
		// answers that report by stopping the service, that there is nothing left
		// for that Stop call to do.
		close(doneCh)
		if !crashed { // stopped by Stop call
			return
		}
		s.startStopMutex.Lock()
		s.portMutex.Lock()
		if ctx.Err() == nil { // no Stop call took over while waiting for the mutex
			_ = s.cleanup()
		}
		s.portMutex.Unlock()
		s.startStopMutex.Unlock()

		// The report is made without the mutexes held, and given up on once the
		// service is stopped. The port forwarding loop reads this channel while
		// it runs, but it leaves the service behind when it stops on a fatal
		// error: a send holding the start stop mutex forever prevents the
		// service from ever being stopped, since Stop waits for the very
		// goroutine reporting the crash. Nothing waits on the done channel once it
		// is closed, so Stop releases this send by canceling the context instead.
		select {
		case runError <- err:
		case <-ctx.Done():
		}
	}(keepPortCtx, s.settings.PortForwarder, obj, readyCh, runErrorCh, keepPortDoneCh)
	<-readyCh

	return runErrorCh, nil
}

func (s *Service) onNewPorts(ctx context.Context, internalToExternalPorts map[uint16]uint16) (err error) {
	s.logger.Info(portPairsToString(internalToExternalPorts))

	externalPorts := slices.Collect(maps.Values(internalToExternalPorts))
	externalToInternalPorts := make(map[uint16]uint16, len(internalToExternalPorts))
	for internal, external := range internalToExternalPorts {
		externalToInternalPorts[external] = internal
	}
	slices.Sort(externalPorts)
	internalPorts := make([]uint16, len(externalPorts))
	userRedirectionEnabled := !slices.Equal(s.settings.ListeningPorts, []uint16{0})
	for i, port := range externalPorts {
		internalPort := externalToInternalPorts[port]
		internalPorts[i] = internalPort
		err = s.portAllower.SetAllowedPort(ctx, internalPort, s.settings.Interface)
		if err != nil {
			return fmt.Errorf("allowing port in firewall: %w", err)
		}

		var destinationPort uint16
		switch {
		case userRedirectionEnabled: // precedence over auto redirection
			destinationPort = s.settings.ListeningPorts[i]
		case port != internalPort: // auto redirection needed, source and destination ports differ
			destinationPort = port
		default:
			// No redirection needed, source and destination ports are the same.
			continue
		}

		err = s.portAllower.RedirectPort(ctx, s.settings.Interface, internalPort, destinationPort)
		if err != nil {
			return fmt.Errorf("redirecting port %d to %d in firewall: %w",
				internalPort, destinationPort, err)
		}
	}

	err = s.writePortForwardedFile(externalPorts)
	if err != nil {
		_ = s.cleanup()
		return fmt.Errorf("writing port file: %w", err)
	}

	s.ports = make([]uint16, len(internalToExternalPorts))
	copy(s.ports, externalPorts)
	s.internalPorts = internalPorts

	if s.settings.UpCommand != "" {
		logger := &loggerWithPrefix{
			prefix: "up command: ",
			logger: s.logger,
		}
		err = runCommand(ctx, s.cmder, logger, s.settings.UpCommand, externalPorts, s.settings.Interface)
		if err != nil {
			err = fmt.Errorf("running up command: %w", err)
			s.logger.Error(err.Error())
		}
	}

	return nil
}
