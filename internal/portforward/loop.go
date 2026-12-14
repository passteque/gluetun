package portforward

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/portforward/service"
	"github.com/qdm12/gluetun/internal/provider/protonvpn"
)

// ErrServiceNotRunning is given back to a [Loop.SetPortsForwarded] call asking for
// ports while no port forwarding service runs, which happens in the short
// time before the run loop starts the first one. The loop starts one on its
// own, so the caller can try again later.
var ErrServiceNotRunning = errors.New("port forwarding service is not running, try again later")

type Loop struct {
	// State
	settings      Settings
	settingsMutex sync.RWMutex
	// service is replaced by the run goroutine on every update, and called by
	// the API methods from the HTTP handler goroutines. The mutex is held for
	// the whole execution of those methods, so a service is never replaced nor
	// stopped while one of its calls is in progress.
	service      Service
	serviceMutex sync.Mutex
	// vpnDown interrupts a service start which would delay a VPN down update.
	vpnDown vpnDownSignal
	// Fixed injected objects
	routing     Routing
	client      *http.Client
	portAllower PortAllower
	publicIP    PublicIPRefresher
	logger      Logger
	cmder       Cmder
	// Fixed parameters
	uid, gid int
	// Mock functions
	newTimer func(duration time.Duration) timer
	now      func() time.Time
	// Internal channels and locks
	// runCtx is used to detect when the loop has exited
	// when performing an update
	runCtx        context.Context //nolint:containedctx
	runCancel     context.CancelFunc
	runDone       <-chan struct{}
	updateTrigger chan<- Settings
	updatedResult <-chan error
}

func NewLoop(settings settings.PortForwarding, routing Routing,
	client *http.Client, portAllower PortAllower, publicIP PublicIPRefresher,
	logger Logger, cmder Cmder, uid, gid int,
) *Loop {
	return &Loop{
		settings: Settings{
			VPNIsUp: ptrTo(false),
			Service: service.Settings{
				Enabled:        settings.Enabled,
				Filepath:       *settings.Filepath,
				UpCommand:      *settings.UpCommand,
				DownCommand:    *settings.DownCommand,
				ListeningPorts: settings.ListeningPorts,
				PortsCount:     settings.PortsCount,
			},
		},
		routing:     routing,
		client:      client,
		portAllower: portAllower,
		publicIP:    publicIP,
		logger:      logger,
		cmder:       cmder,
		uid:         uid,
		gid:         gid,
		newTimer: func(duration time.Duration) timer {
			return &timeTimer{timer: time.NewTimer(duration)}
		},
		now: time.Now,
	}
}

func (l *Loop) String() string {
	return "port forwarding loop"
}

func (l *Loop) Start(_ context.Context) (runError <-chan error, _ error) {
	l.runCtx, l.runCancel = context.WithCancel(context.Background())
	runDone := make(chan struct{})
	l.runDone = runDone

	updateTrigger := make(chan Settings)
	l.updateTrigger = updateTrigger
	updateResult := make(chan error)
	l.updatedResult = updateResult
	runErrorCh := make(chan error)

	go func() {
		// Canceled when the loop is over, whatever the reason, so a caller
		// waiting in UpdateWith is released instead of blocked forever.
		defer l.runCancel()
		l.run(l.runCtx, runDone, runErrorCh, updateTrigger, updateResult)
	}()

	return runErrorCh, nil
}

// stopPreviousService stops the service a previous round of the run loop
// started. There is none the first time the run loop asks for one. Failing to
// stop it is fatal, since the firewall rules and the forwarded port it left
// behind would be taken over by a second service.
func (l *Loop) stopPreviousService() (err error) {
	previousService := l.currentService()
	if previousService == nil {
		return nil
	}

	err = previousService.Stop()
	if err != nil {
		return fmt.Errorf("stopping previous service: %w", err)
	}
	return nil
}

func (l *Loop) run(runCtx context.Context, runDone chan<- struct{},
	runErrorCh chan<- error, updateTrigger <-chan Settings,
	updateResult chan<- error,
) {
	defer close(runDone)

	var serviceRunError <-chan error
	// When the service of the current run started, to tell a service which ran
	// for long enough from one which crashed right away. Unused while no service
	// has started, since only a running service reports a crash.
	var serviceStartedAt time.Time
	// A retry is pending when retries.after is not nil, the channel being nil
	// when there is no pending retry, so the select below ignores that case.
	retries := newRetryState(l.newTimer)
	// Whatever ends the run, no timer is left armed for a failure the run has
	// already dealt with, since nobody stops it once the run goroutine is gone.
	defer retries.stop()

	for {
		updateReceived := false
		select {
		case <-runCtx.Done():
			// Stop call takes care of stopping the service
			return
		case partialUpdate := <-updateTrigger:
			updatedSettings, err := l.settings.updateWith(partialUpdate, *l.settings.VPNIsUp)
			if err != nil {
				sendUnlessRunOver(runCtx, updateResult, err)
				continue
			}
			updateReceived = true
			retries.reset()
			l.settingsMutex.Lock()
			l.settings = updatedSettings
			l.settingsMutex.Unlock()
		case err := <-serviceRunError:
			// The service crashed and cleaned itself up. Restarting it right away
			// would call the provider API as fast as it keeps crashing, so a crash
			// waits for a retry delay too, like a failed start. An accepted update
			// still restarts the service right away, whatever the delay reached.
			// A service which ran for long enough did well enough to forget the
			// failures it survived, so a later failure of an otherwise working
			// service is retried at the default delay. A service which crashed as
			// fast as it started does not: it would otherwise restart the delay and
			// the count on every crash, and be retried at the default delay forever
			// without ever giving up.
			if runTime := l.now().Sub(serviceStartedAt); runTime >= stableServiceRunTime {
				retries.reset()
			}
			if reportFailure(runCtx, l.logger, &retries,
				fmt.Errorf("keeping port forwarded: %w", err),
				false, updateResult, runErrorCh) {
				return
			} else if errors.Is(err, protonvpn.ErrPortForwardedChange) {
				err := l.publicIP.RunOnce(runCtx)
				if err != nil && runCtx.Err() == nil {
					l.logger.Warn("refreshing public IP information: " + err.Error())
				}
			}
			continue
		case <-retries.after:
			// The pending retry is over, the timer has nothing left to stop
			retries.timer, retries.after = nil, nil
		}
		// Any pending retry is superseded by the restart below. Stopping it
		// prevents a later restart of a working service, remapping the port
		// forwarded for the failure it was scheduled for.
		retries.stop()

		err := l.stopPreviousService()
		if err != nil {
			sendUnlessRunOver(runCtx, runErrorCh, err)
			return
		}

		serviceSettings := l.settings.Service.Copy()
		// Only enable port forward if the VPN tunnel is up
		*serviceSettings.Enabled = *serviceSettings.Enabled && *l.settings.VPNIsUp

		if serviceSettings.PortForwarder != nil {
			serviceSettings.PortForwarder = cancelablePortForwarder{
				PortForwarder: serviceSettings.PortForwarder,
				vpnContext:    l.vpnDown.context(),
			}
		}

		newService := service.New(serviceSettings, l.routing, l.client,
			l.portAllower, l.logger, l.cmder, l.uid, l.gid)
		l.setService(newService)

		// Taken before the start call, so the time it takes to start a service
		// counts in its run time, which is what tells a service crashing as fast
		// as it started from one which ran for a while.
		serviceStartedAt = l.now()
		serviceRunError, err = newService.Start(runCtx)
		if err != nil {
			if reportFailure(runCtx, l.logger, &retries,
				fmt.Errorf("starting port forwarding service: %w", err),
				updateReceived, updateResult, runErrorCh) {
				return
			}
			continue
		}

		// The delay and the count are not reset here: a service which crashes as
		// fast as it started would go back to the default delay and an empty count
		// on every crash. They are reset once the service has run for long enough,
		// which the crash above and an accepted update tell about.
		if updateReceived {
			// Signal to the Update call that the service has started.
			sendUnlessRunOver(runCtx, updateResult, nil)
		}
	}
}

// sendUnlessRunOver hands a message to an unbuffered channel of the run loop,
// unless the run is over before a reader takes it. A caller waiting in
// [Loop.UpdateWith] listens on the same context and the stop of the loop
// releases it, and the run goroutine cannot stay parked on a send nobody is
// left to answer: [Loop.Stop] waits for that goroutine to end.
func sendUnlessRunOver(runCtx context.Context, messageCh chan<- error, message error) {
	select {
	case messageCh <- message:
	case <-runCtx.Done():
	}
}

func (l *Loop) UpdateWith(partialUpdate Settings) (err error) {
	l.vpnDown.record(partialUpdate.VPNIsUp)

	select {
	case l.updateTrigger <- partialUpdate:
		select {
		case err = <-l.updatedResult:
			return err
		case <-l.runCtx.Done():
			return l.runCtx.Err()
		}
	case <-l.runCtx.Done():
		// loop has been stopped, no update can be done
		return l.runCtx.Err()
	}
}

func (l *Loop) Stop() (err error) {
	l.runCancel()
	<-l.runDone

	l.serviceMutex.Lock()
	defer l.serviceMutex.Unlock()

	if l.service == nil {
		return nil
	}
	return l.service.Stop()
}

func (l *Loop) GetPortsForwarded() (ports []uint16) {
	l.serviceMutex.Lock()
	defer l.serviceMutex.Unlock()

	if l.service == nil {
		return nil
	}
	return l.service.GetPortsForwarded()
}

func (l *Loop) SetPortsForwarded(ports []uint16) (err error) {
	l.serviceMutex.Lock()
	defer l.serviceMutex.Unlock()

	if l.service == nil {
		return fmt.Errorf("%w", ErrServiceNotRunning)
	}
	return l.service.SetPortsForwarded(l.runCtx, ports)
}

// currentService returns the service of the current run. It is nil as long as
// the loop has not started one, and stays the stopped one once the loop has
// stopped, since the Stop call does not clear the field.
func (l *Loop) currentService() Service { //nolint:ireturn
	l.serviceMutex.Lock()
	defer l.serviceMutex.Unlock()
	return l.service
}

// setService replaces the service of the current run, the run goroutine being
// the only one to call it once the previous service has been stopped.
func (l *Loop) setService(newService Service) {
	l.serviceMutex.Lock()
	defer l.serviceMutex.Unlock()
	l.service = newService
}

func ptrTo[T any](value T) *T {
	return &value
}
