package dns

import (
	"context"

	"github.com/qdm12/gluetun/internal/constants"
)

func (l *Loop) Run(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	select {
	case <-l.start:
	case <-ctx.Done():
		return
	}

	for ctx.Err() == nil {
		// Upper scope variable for the DNS forwarder server only,
		// holding the channel of unexpected server errors.
		var runError <-chan error

		for {
			settings := l.GetSettings()
			var err error
			if *settings.ServerEnabled {
				runError, err = l.setupServer(ctx, settings)
				if err == nil {
					l.logger.Infof("ready and using DNS server with %s upstream resolvers", settings.UpstreamType)
					break
				}
			} else {
				err = l.usePlainServers(settings.UpstreamPlainAddresses)
				if err == nil {
					l.logger.Infof("ready and using plain DNS resolvers: %v", settings.UpstreamPlainAddresses)
					break
				}
			}

			l.signalOrSetStatus(ctx, constants.Crashed)
			if ctx.Err() != nil {
				return
			}
			l.logAndWait(ctx, err)
		}

		l.backoffTime = defaultBackoffTime
		l.signalOrSetStatus(ctx, constants.Running)

		l.userTrigger = false

		exitLoop := l.runWait(ctx, runError)
		if exitLoop {
			return
		}
	}
}

func (l *Loop) runWait(ctx context.Context, runError <-chan error) (exitLoop bool) {
	for {
		select {
		case <-ctx.Done():
			l.stopServerIfAny()
			// TODO revert OS and Go nameserver when exiting
			return true
		case <-l.stop:
			l.userTrigger = true
			l.logger.Info("stopping")
			l.stopServerIfAny()
			l.stopped <- struct{}{}
		case <-l.start:
			l.userTrigger = true
			l.logger.Info("starting")
			return false
		case err := <-runError: // unexpected error
			l.removeDNSPortRedirect()
			l.statusManager.SetStatus(constants.Crashed)
			l.logAndWait(ctx, err)
			return false
		}
	}
}

func (l *Loop) stopServerIfAny() {
	defer l.removeDNSPortRedirect()
	if l.server == nil {
		return
	}
	stopErr := l.server.Stop()
	if stopErr != nil {
		l.logger.Error("stopping server: " + stopErr.Error())
	}
}

func (l *Loop) removeDNSPortRedirect() {
	if l.redirectedDNSPort == 0 {
		return
	}
	const defaultDNSPort = 53
	const removeRedirectionPort = 0 // A zero destination port removes the redirection.
	err := l.portRedirector.RedirectPort(context.Background(), "*", defaultDNSPort, removeRedirectionPort)
	if err != nil {
		l.logger.Error("removing DNS port redirection: " + err.Error())
		return
	}
	l.redirectedDNSPort = 0
}
