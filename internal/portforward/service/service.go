package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
)

type Service struct {
	// State
	portMutex sync.RWMutex
	// internalToExternalPorts maps the ports the firewall rules are
	// set on to the forwarded ports.
	internalToExternalPorts map[uint16]uint16
	// Fixed parameters
	settings Settings
	puid     int
	pgid     int
	// Fixed injected objects
	routing     Routing
	client      *http.Client
	portAllower PortAllower
	logger      Logger
	cmder       Cmder
	// Internal channels and locks
	startStopMutex sync.Mutex
	keepPortCancel context.CancelFunc
	keepPortDoneCh <-chan struct{}
}

func New(settings Settings, routing Routing, client *http.Client,
	portAllower PortAllower, logger Logger, cmder Cmder, puid, pgid int,
) *Service {
	return &Service{
		// Fixed parameters
		settings: settings,
		puid:     puid,
		pgid:     pgid,
		// Fixed injected objects
		routing:     routing,
		client:      client,
		portAllower: portAllower,
		logger:      logger,
		cmder:       cmder,
	}
}

func (s *Service) GetPortsForwarded() (ports []uint16) {
	s.portMutex.RLock()
	defer s.portMutex.RUnlock()
	return sortedExternalPorts(s.internalToExternalPorts)
}

func sortedExternalPorts(internalToExternalPorts map[uint16]uint16) (ports []uint16) {
	ports = make([]uint16, 0, len(internalToExternalPorts))
	ports = slices.AppendSeq(ports, maps.Values(internalToExternalPorts))
	slices.Sort(ports)
	return ports
}

func (s *Service) SetPortsForwarded(ctx context.Context, ports []uint16) (err error) {
	s.startStopMutex.Lock()
	defer s.startStopMutex.Unlock()
	s.portMutex.Lock()
	defer s.portMutex.Unlock()

	hasPortForwardingCodeRunning := !strings.HasSuffix(s.settings.PortForwarder.Name(), "[not supported]")
	if hasPortForwardingCodeRunning {
		return errors.New("setting port forwarded at runtime is not supported with internally running port forwarding code")
	}

	slices.Sort(ports)
	if slices.Equal(sortedExternalPorts(s.internalToExternalPorts), ports) {
		return nil
	}

	// Each port is redirected to the listening port at the same position.
	// This is checked first, so that nothing changes if the ports are refused.
	userRedirectionEnabled := !slices.Equal(s.settings.ListeningPorts, []uint16{0})
	if userRedirectionEnabled && len(ports) > len(s.settings.ListeningPorts) {
		return fmt.Errorf("cannot set %d ports forwarded with only %d listening ports",
			len(ports), len(s.settings.ListeningPorts))
	}

	err = s.cleanup()
	if err != nil {
		return fmt.Errorf("cleaning up: %w", err)
	}

	internalToExternalPorts := make(map[uint16]uint16, len(ports))
	for _, port := range ports {
		internalToExternalPorts[port] = port
	}
	err = s.onNewPorts(ctx, internalToExternalPorts)
	if err != nil {
		return fmt.Errorf("handling new ports: %w", err)
	}

	return nil
}
