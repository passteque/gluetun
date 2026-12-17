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
	// startAbort interrupts the first port forward of the service being started,
	// and is nil while no service is starting. abortAsked keeps a request to
	// interrupt which found no service starting, so the next start is interrupted
	// as soon as it arms. The run goroutine arms one abort per service start, and
	// [Loop.UpdateWith] asks for it from the goroutine of the caller asking for
	// the update, hence the mutex.
	startAbort context.CancelCauseFunc
	abortAsked bool
	abortMutex sync.Mutex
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

// startService starts a port forwarding service with the settings of the loop,
// and gives back the error of the start, wrapped the way the run loop reports it.
// Its first port forward only is armed for the VPN going down, and an interrupted
// start says so with [errAbortedVPNDown], which the run loop tells apart from a
// failure of the provider.
func (l *Loop) startService(runCtx context.Context) (serviceRunError <-chan error, err error) {
	serviceSettings := l.settings.Service.Copy()
	// Only enable port forward if the VPN tunnel is up
	*serviceSettings.Enabled = *serviceSettings.Enabled && *l.settings.VPNIsUp

	// The first port forward waits for the gateway of the VPN server to answer,
	// which takes minutes when it does not, and the loop takes no update before
	// the service is started. Only that call is armed for the VPN going down: the
	// firewall changes and the up command are quick, and interrupting them halfway
	// would leave firewall rules behind, since a service cleans up only the ports
	// it recorded, which happens once they have all been allowed.
	vpnDown, standDown := l.armStartAbort(runCtx)
	if serviceSettings.PortForwarder != nil {
		serviceSettings.PortForwarder = abortOnVPNDown{
			portForwarder: serviceSettings.PortForwarder,
			vpnDown:       vpnDown,
		}
	}

	newService := service.New(serviceSettings, l.routing, l.client,
		l.portAllower, l.logger, l.cmder, l.uid, l.gid)
	l.setService(newService)

	serviceRunError, err = newService.Start(runCtx)
	standDown()
	if err == nil {
		return serviceRunError, nil
	}
	if errors.Is(context.Cause(vpnDown), errAbortedVPNDown) {
		// The error the provider gives back is the one of the interrupted call, and
		// says nothing about the VPN going down, which is no failure of the provider
		// either: the update announcing it is on its way to the loop.
		return nil, fmt.Errorf("starting port forwarding service: %w", errAbortedVPNDown)
	}
	return nil, fmt.Errorf("starting port forwarding service: %w", err)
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

		// Taken before the start call, so the time it takes to start a service
		// counts in its run time, which is what tells a service crashing as fast
		// as it started from one which ran for a while.
		serviceStartedAt = l.now()
		serviceRunError, err = l.startService(runCtx)
		if err != nil {
			if reportFailure(runCtx, l.logger, &retries, err,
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

// armStartAbort gives the service about to start the context to interrupt its
// first port forward with, canceled by the next [Loop.askAbortStart] announcing
// the VPN is down. A fresh context is armed per service start, so nothing has to
// be re-armed once the VPN is up again, and an interruption asked for before the
// arm is applied right away, the request being spent by the arm taking it. The
// function given back stands the arm down, which the run loop calls once the
// service has started or failed to start, so a later VPN going down finds no
// service start to interrupt, and asks again instead.
func (l *Loop) armStartAbort(runCtx context.Context) (vpnDown context.Context, standDown func()) {
	vpnDown, abort := context.WithCancelCause(runCtx)
	l.abortMutex.Lock()
	asked := l.abortAsked
	l.startAbort, l.abortAsked = abort, false
	l.abortMutex.Unlock()
	if asked {
		abort(errAbortedVPNDown)
	}

	return vpnDown, func() {
		l.abortMutex.Lock()
		l.startAbort = nil
		l.abortMutex.Unlock()
		abort(nil)
	}
}

// askAbortStart interrupts the first port forward of the service the run loop is
// starting, since a gateway which does not answer keeps the loop busy for
// minutes, out of reach of the update asking it to stop. If no service is
// starting the request waits for the start about to arm instead, so a VPN going
// down while the loop is between two starts is not missed.
func (l *Loop) askAbortStart() {
	l.abortMutex.Lock()
	abort := l.startAbort
	l.abortAsked = true
	l.abortMutex.Unlock()
	if abort == nil {
		return
	}
	abort(errAbortedVPNDown)
}

func (l *Loop) UpdateWith(partialUpdate Settings) (err error) {
	if partialUpdate.VPNIsUp != nil && !*partialUpdate.VPNIsUp {
		l.askAbortStart()
	}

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
