package service

import (
	"context"
	"fmt"
	"slices"
	"time"
)

func (s *Service) Stop() (err error) {
	s.startStopMutex.Lock()
	defer s.startStopMutex.Unlock()

	s.portMutex.RLock()
	portsEmpty := len(s.internalToExternalPorts) == 0
	s.portMutex.RUnlock()

	keepPortRunning := s.keepPortCancel != nil
	if keepPortRunning {
		// The keep port goroutine may have already exited after a crash.
		select {
		case <-s.keepPortDoneCh:
			keepPortRunning = false
		default:
		}
	}

	if portsEmpty && !keepPortRunning {
		// TODO replace with goservices.ErrAlreadyStopped
		// The keep port goroutine has crashed and cleaned the service up, and may
		// still be waiting to report its failure on a run error channel nobody
		// reads anymore. Nothing waits on the done channel from here, so the
		// context is canceled to release the goroutine instead of leaving it
		// parked on that send for the whole program life.
		if s.keepPortCancel != nil {
			s.keepPortCancel()
		}
		return nil
	}

	s.logger.Info("stopping")

	// The keep port goroutine may not be running if ports were set
	// at runtime by [Service.SetPortsForwarded] while port forwarding is
	// disabled, such as with providers without internal port
	// forwarding code support.
	if s.keepPortCancel != nil {
		s.keepPortCancel()
		// The keep port goroutine closes the done channel without waiting for the
		// start stop mutex held here, otherwise this wait could never be satisfied
		// by a goroutine crashing at the same time as this call.
		<-s.keepPortDoneCh
	}

	return s.cleanup()
}

func (s *Service) cleanup() (err error) {
	if s.settings.DownCommand != "" {
		const downTimeout = 60 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), downTimeout)
		defer cancel()
		logger := &loggerWithPrefix{
			prefix: "down command: ",
			logger: s.logger,
		}
		err = runCommand(ctx, s.cmder, logger, s.settings.DownCommand,
			sortedExternalPorts(s.internalToExternalPorts), s.settings.Interface)
		if err != nil {
			err = fmt.Errorf("running down command: %w", err)
			s.logger.Error(err.Error())
		}
	}

	redirectionWasEnabled := !slices.Equal(s.settings.ListeningPorts, []uint16{0})
	for internalPort, port := range s.internalToExternalPorts {
		err = s.portAllower.RemoveAllowedPort(context.Background(), internalPort, s.settings.Interface)
		if err != nil {
			return fmt.Errorf("blocking previous port in firewall: %w", err)
		}

		// A redirection is also set automatically if the internal and external ports differ.
		if redirectionWasEnabled || internalPort != port {
			ctx := context.Background()
			const listeningPort = 0 // 0 to clear the redirection
			err = s.portAllower.RedirectPort(ctx, s.settings.Interface, internalPort, listeningPort)
			if err != nil {
				return fmt.Errorf("removing previous port redirection in firewall: %w", err)
			}
		}
	}

	s.internalToExternalPorts = nil

	err = s.writePortForwardedFile(nil)
	if err != nil {
		return fmt.Errorf("clearing port file: %w", err)
	}

	return nil
}
