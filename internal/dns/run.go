package dns

import (
	"context"

	"github.com/qdm12/dns/v2/pkg/nameserver"
	"github.com/qdm12/gluetun/internal/constants"
)

// Gluetun's DNS server listens on the wildcard port 53, so it answers on
// every address of the container. A system nameserver matching one of them
// would have its question forwarded back to the server which received it.
const (
	excludeOwnIPv4Addresses = true
	excludeOwnIPv6Addresses = true
)

func (l *Loop) Run(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	var err error
	settings := l.GetSettings()
	l.localResolvers, err = nameserver.GetPrivateDNSServers(nameserver.SettingsPrivateDNS{
		PublicCIDRsAsLocal:      settings.PublicNameserverCIDRsAsLocal,
		ExcludeOwnIPv4Addresses: excludeOwnIPv4Addresses,
		ExcludeOwnIPv6Addresses: excludeOwnIPv6Addresses,
	})
	if err != nil {
		l.logger.Error("getting private DNS servers: " + err.Error())
		return
	}

	select {
	case <-l.start:
	case <-ctx.Done():
		return
	}

	for ctx.Err() == nil {
		// Upper scope variables for the DNS forwarder server only
		// Their values are to be used if DOT=off
		var runError <-chan error

		for {
			settings = l.GetSettings()
			var err error
			if *settings.ServerEnabled { //nolint:nestif
				runError, err = l.setupServer(ctx, settings)
				if err == nil {
					l.logger.Infof("ready and using DNS server with %s upstream resolvers", settings.UpstreamType)
					err = l.updateFiles(ctx, settings)
					if err != nil {
						l.logger.Warn("downloading block lists failed, skipping: " + err.Error())
					}
					break
				}
			} else {
				err = l.usePlainServers(settings.UpstreamPlainAddresses)
				if err == nil {
					l.logger.Infof("ready and using plain DNS resolvers: %v", settings.UpstreamPlainAddresses)
					break
				}
			}

			l.signalOrSetStatus(constants.Crashed)
			if ctx.Err() != nil {
				return
			}
			l.logAndWait(ctx, err)
		}

		l.backoffTime = defaultBackoffTime
		l.signalOrSetStatus(constants.Running)

		l.userTrigger = false

		l.checkResolvers(ctx, *settings.ResolversCheck)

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
			l.statusManager.SetStatus(constants.Crashed)
			l.logAndWait(ctx, err)
			return false
		}
	}
}

func (l *Loop) stopServerIfAny() {
	if l.server == nil {
		return
	}
	stopErr := l.server.Stop()
	if stopErr != nil {
		l.logger.Error("stopping server: " + stopErr.Error())
	}
}
