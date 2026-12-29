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

		settings := l.GetSettings()
		for !*settings.KeepNameserver && *settings.ServerEnabled {
			var err error
			runError, err = l.setupServer(ctx)
			if err == nil {
				l.backoffTime = defaultBackoffTime
				l.logger.Info("ready")
				break
			}

			l.signalOrSetStatus(ctx, constants.Crashed)

			if ctx.Err() != nil {
				return
			}
			l.logAndWait(ctx, err)
			settings = l.GetSettings()
		}
		l.signalOrSetStatus(ctx, constants.Running)

		settings = l.GetSettings()
		if !*settings.KeepNameserver && !*settings.ServerEnabled {
			const fallback = false
			l.useUnencryptedDNS(fallback)
		}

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
			settings := l.GetSettings()
			if !*settings.KeepNameserver && *settings.ServerEnabled {
				l.stopServer()
				// TODO revert OS and Go nameserver when exiting
			}
			return true
		case <-l.stop:
			l.userTrigger = true
			l.logger.Info("stopping")
			settings := l.GetSettings()
			if !*settings.KeepNameserver && *settings.ServerEnabled {
				const fallback = false
				l.useUnencryptedDNS(fallback)
				l.stopServer()
			}
			l.stopped <- struct{}{}
		case <-l.start:
			l.userTrigger = true
			l.logger.Info("starting")
			return false
		case err := <-runError: // unexpected error
			l.removeDNSPortRedirect()
			l.statusManager.SetStatus(constants.Crashed)
			const fallback = true
			l.useUnencryptedDNS(fallback)
			l.logAndWait(ctx, err)
			return false
		}
	}
}

func (l *Loop) stopServer() {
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
