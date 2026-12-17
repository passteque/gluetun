package portforward

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/portforward/service"
	"github.com/qdm12/gluetun/internal/provider/protonvpn"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// hangContext returns a context canceled shortly after a wait started, so a
// loop wedged by a bug fails with a clear message instead of hanging the whole
// package until the go test timeout.
func hangContext(t *testing.T) context.Context {
	t.Helper()
	const hangTimeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), hangTimeout)
	t.Cleanup(cancel)
	return ctx
}

// fakeClock is a clock the test advances by hand, so the uptime of a service
// reaching minutes is simulated without waiting for them. The loop reads it on
// its own goroutine while the test advances it from a mock call running on the
// service goroutine, hence the mutex.
type fakeClock struct {
	nowMutex sync.Mutex
	now      time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Now()}
}

func (c *fakeClock) Now() (now time.Time) {
	c.nowMutex.Lock()
	defer c.nowMutex.Unlock()
	return c.now
}

func (c *fakeClock) Advance(by time.Duration) {
	c.nowMutex.Lock()
	defer c.nowMutex.Unlock()
	c.now = c.now.Add(by)
}

func expectWait(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-hangContext(t).Done():
		t.Fatalf("timed out waiting for %s", description)
	}
}

// expectTick makes a retry of the loop fire. The loop waits on the channel of
// a mock timer, so the send only succeeds once the loop is parked on it, and
// the retry is ordered by the test rather than by the clock.
func expectTick(t *testing.T, ticks chan<- time.Time) {
	t.Helper()
	select {
	case ticks <- time.Now():
	case <-hangContext(t).Done():
		t.Fatal("timed out waiting for the loop to wait on the retry timer")
	}
}

// Test_Loop_failedPortForwardRetry checks the loop retries a port forwarding
// service which failed to start, and never restarts a working one because of
// a failure which has already been dealt with.
func Test_Loop_failedPortForwardRetry(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// retryByTimer is true when the retry is triggered by the retry timer
		// firing, and false when a new update arrives first and supersedes it.
		retryByTimer bool
		// updateRejected is true when an update the loop refuses arrives while
		// the retry timer is pending, and must leave it armed.
		updateRejected bool
		// vpnDownWhilePending is true when the VPN goes down while the retry
		// timer is pending, which supersedes the retry and leaves the loop with
		// a service disabled for as long as the tunnel is down.
		vpnDownWhilePending bool
	}{
		"retried_when_timer_fires": {
			retryByTimer: true,
		},
		"retried_by_update_dropping_timer": {
			retryByTimer: false,
		},
		"retried_when_timer_fires_after_a_rejected_update": {
			retryByTimer:   true,
			updateRejected: true,
		},
		"retried_by_update_following_the_vpn_going_down": {
			vpnDownWhilePending: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)

			const vpnInterface = "tun0"
			const forwardedPort = uint16(45066)
			const retryDelay = 5 * time.Second
			gateway := netip.MustParseAddr("10.2.0.1")
			internalIP := netip.MustParseAddr("10.2.0.2")
			portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
			client := &http.Client{}

			routing := NewMockRouting(ctrl)
			routing.EXPECT().VPNLocalGatewayIP(vpnInterface).Return(gateway, nil).Times(2)
			routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).Return(internalIP, nil).Times(2)
			logger := NewMockLogger(ctrl)
			portAllower := NewMockPortAllower(ctrl)
			portForwarder := NewMockPortForwarder(ctrl)
			objects := utils.PortForwardObjects{
				Logger:     logger,
				Gateway:    gateway,
				InternalIP: internalIP,
				Client:     client,
				PortsCount: 1,
			}

			// The first port forwarding fails, the second one succeeds and is
			// kept until the loop stops
			logger.EXPECT().Info("starting").Times(2)
			failed := portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(nil, errors.New("TCP and UDP external ports differ: 45066 and 60808"))
			// Closed once the service is fully started a second time: the
			// keep port call happens after the port has been forwarded,
			// allowed in the firewall and written to file
			started := make(chan struct{})
			portForwarder.EXPECT().PortForward(runningContext{}, objects).After(failed).
				Return(map[uint16]uint16{forwardedPort: forwardedPort}, nil)
			logger.EXPECT().Info("port forwarded is 45066")
			portAllower.EXPECT().SetAllowedPort(runningContext{}, forwardedPort, vpnInterface).Return(nil)
			logger.EXPECT().Info("writing port file " + portFilepath)
			portForwarder.EXPECT().KeepPortForward(runningContext{}, objects).
				DoAndReturn(func(ctx context.Context, _ utils.PortForwardObjects) error {
					close(started)
					<-ctx.Done()
					return ctx.Err()
				})
			logger.EXPECT().Info("stopping")
			portAllower.EXPECT().RemoveAllowedPort(context.Background(), forwardedPort).Return(nil)
			logger.EXPECT().Info("clearing port file " + portFilepath)

			// The retry timer belongs to the test, which decides when the retry
			// happens, so nothing sleeps and nothing depends on the machine speed.
			retryTimer := NewMocktimer(ctrl)
			ticks := make(chan time.Time)
			retryTimer.EXPECT().C().Return(ticks)
			if !testCase.retryByTimer {
				// Registered before the update below: the loop stops the
				// pending retry as it processes the update. Stopping it is what
				// prevents a second service start, remapping the port forwarded.
				retryTimer.EXPECT().Stop()
			}

			loop := NewLoop(settings.PortForwarding{
				Enabled:        new(true),
				Filepath:       &portFilepath,
				UpCommand:      new(""),
				DownCommand:    new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			}, routing, client, portAllower, PublicIPRefresher(nil),
				logger, Cmder(nil), os.Getuid(), os.Getgid())
			// The factory runs on the loop goroutine, so the delay it is called
			// with is recorded here and compared once the loop is stopped,
			// rather than asserted from a goroutine the test does not control.
			var armedDelay time.Duration
			loop.newTimer = func(duration time.Duration) timer {
				armedDelay = duration
				return retryTimer
			}
			_, err := loop.Start(t.Context())
			require.NoError(t, err)
			// Stopped even when an assertion below fails this goroutine and
			// leaves the loop running: the run context would stay alive with
			// nobody to stop it, and the test would hang until the test binary
			// times out. A second stop is a no-op.
			t.Cleanup(func() { _ = loop.Stop() })

			vpnUp := Settings{
				VPNIsUp: new(true),
				Service: service.Settings{
					PortForwarder: portForwarder,
					Interface:     vpnInterface,
				},
			}
			err = loop.UpdateWith(vpnUp)
			require.ErrorContains(t, err, "TCP and UDP external ports differ")
			assert.ErrorContains(t, err, "retrying in "+retryDelay.String())

			switch {
			case testCase.vpnDownWhilePending:
				// The VPN going down arrives while the retry timer is still
				// pending, so the loop gives up on that retry (the stop is the
				// expectation declared above, since this case is superseded by an
				// update) and restarts the service right away, disabled since the
				// tunnel is down: a disabled service forwards no port and does not
				// call the provider at all, which no expectation covers.
				portForwarder.EXPECT().Name().Return(providers.Protonvpn) // settings validation
				downUpdate := Settings{
					VPNIsUp: new(false),
					Service: service.Settings{
						PortForwarder: portForwarder,
						Interface:     vpnInterface,
					},
				}
				err = loop.UpdateWith(downUpdate)
				require.NoError(t, err)
				// Back up, the service starts for real this time, and the
				// disabled service in between is stopped on its way out. The VPN
				// was down, so this update is validated as if the program was
				// starting, and the port forwarder name is not asked for.
				err = loop.UpdateWith(vpnUp)
				require.NoError(t, err)
			case testCase.updateRejected:
				// Arrives while the retry timer is still pending, and is refused
				// by the settings validation of the loop. No service restart
				// happens, and so no timer is stopped either: no Stop call is
				// expected here, and the retry below still fires.
				portForwarder.EXPECT().Name().Return(providers.Protonvpn) // settings validation
				rejectedUpdate := Settings{
					VPNIsUp: new(true),
					Service: service.Settings{PortsCount: 6},
				}
				err = loop.UpdateWith(rejectedUpdate)
				require.ErrorContains(t, err, "ports count too high: 6 > 5")
				expectTick(t, ticks)
			case testCase.retryByTimer:
				expectTick(t, ticks)
			default:
				// Arrives while the retry timer is still pending
				portForwarder.EXPECT().Name().Return(providers.Protonvpn) // settings validation
				err = loop.UpdateWith(vpnUp)
				require.NoError(t, err)
			}

			expectWait(t, started, "the port forwarding service to start again")
			assert.Equal(t, []uint16{forwardedPort}, loop.GetPortsForwarded())

			// Any other service start is unexpected and fails the test, since
			// only the test can make the retry timer fire
			err = loop.Stop()
			require.NoError(t, err)
			// The only failure of the test is retried after the default delay
			assert.Equal(t, retryDelay, armedDelay)
		})
	}
}

// Test_Loop_failedPortForwardRetryBackoff checks the delay announced for the
// next retry doubles at each failure and is held at a maximum, so a server
// which will never support port forwarding does not log and call the provider
// API every few seconds for the whole tunnel session.
func Test_Loop_failedPortForwardRetryBackoff(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	const vpnInterface = "tun0"
	gateway := netip.MustParseAddr("10.2.0.1")
	internalIP := netip.MustParseAddr("10.2.0.2")
	portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
	client := &http.Client{}
	errPortForward := errors.New("TCP and UDP external ports differ: 45066 and 60808")
	// The delay announced with each failed service start, one entry per attempt.
	// It doubles at each failure and is then held at 5 minutes, so 5m20s, which
	// would come after 160s, is never announced.
	retryDelays := []time.Duration{
		5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
		80 * time.Second, 160 * time.Second,
		5 * time.Minute, 5 * time.Minute, 5 * time.Minute,
	}
	// Part of the error logged with the retry delay, whatever wrapped it on the
	// way from the port forwarder up to the loop
	retryError := func(retryDelay time.Duration) string {
		return errPortForward.Error() + " - retrying in " + retryDelay.String()
	}

	routing := NewMockRouting(ctrl)
	routing.EXPECT().VPNLocalGatewayIP(vpnInterface).
		Return(gateway, nil).Times(len(retryDelays))
	routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).
		Return(internalIP, nil).Times(len(retryDelays))
	logger := NewMockLogger(ctrl)
	portAllower := NewMockPortAllower(ctrl)
	portForwarder := NewMockPortForwarder(ctrl)
	objects := utils.PortForwardObjects{
		Logger:     logger,
		Gateway:    gateway,
		InternalIP: internalIP,
		Client:     client,
		PortsCount: 1,
	}

	// The last attempt is the one arming the retry never consumed, and the test
	// stops the loop right after it. Without a signal that the attempt has been
	// logged, the stop cancels the context the service of that attempt starts
	// with, and the runningContext matcher turns it down.
	lastAttemptLogged := make(chan struct{})
	logger.EXPECT().Info("starting").Times(len(retryDelays))
	for i, retryDelay := range retryDelays {
		portForwarder.EXPECT().PortForward(runningContext{}, objects).
			Return(nil, errPortForward)
		switch i {
		case 0:
			// The first failure is sent back to the update caller, which logs it.
			// The following ones are logged by the loop itself.
		case len(retryDelays) - 1:
			logger.EXPECT().Error(errorContaining{substring: retryError(retryDelay)}).
				DoAndReturn(func(string) { close(lastAttemptLogged) })
		default:
			logger.EXPECT().Error(errorContaining{substring: retryError(retryDelay)})
		}
	}

	retryTimer := NewMocktimer(ctrl)
	ticks := make(chan time.Time)
	retryTimer.EXPECT().C().Return(ticks).Times(len(retryDelays))
	// The loop is stopped while a retry is pending, and stops the timer with it,
	// so the run goroutine never leaves a timer armed behind it.
	retryTimer.EXPECT().Stop()

	loop := NewLoop(settings.PortForwarding{
		Enabled:        new(true),
		Filepath:       &portFilepath,
		UpCommand:      new(""),
		DownCommand:    new(""),
		ListeningPorts: []uint16{0},
		PortsCount:     1,
	}, routing, client, portAllower, PublicIPRefresher(nil),
		logger, Cmder(nil), os.Getuid(), os.Getgid())
	// The delay the timer is armed with is not the one the loop logs, and a
	// mismatch would leave the test on the announced ladder while the loop
	// waits on another one. The loop is the only writer of the slice, and Stop
	// waits for the run goroutine to end before the test reads it back.
	var armedDelays []time.Duration
	loop.newTimer = func(delay time.Duration) timer {
		armedDelays = append(armedDelays, delay)
		return retryTimer
	}
	_, err := loop.Start(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = loop.Stop() })

	vpnUp := Settings{
		VPNIsUp: new(true),
		Service: service.Settings{
			PortForwarder: portForwarder,
			Interface:     vpnInterface,
		},
	}
	err = loop.UpdateWith(vpnUp)
	require.ErrorContains(t, err, retryError(retryDelays[0]))

	// Every attempt is driven by an event and the test never sleeps.
	for range retryDelays[1:] {
		expectTick(t, ticks)
	}
	select {
	case <-lastAttemptLogged:
	case <-hangContext(t).Done():
		t.Fatal("last attempt was never logged")
	}

	err = loop.Stop()
	require.NoError(t, err)
	assert.Equal(t, retryDelays, armedDelays)
}

// Test_Loop_failedPortForwardRetryGivesUp checks the run ends with a fatal
// error once maxRetryAttempts failures have piled up, since only a restart of
// the program asks the provider for another VPN server, which is what a server
// refusing to forward a port for the two hours of retrying needs.
func Test_Loop_failedPortForwardRetryGivesUp(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	const vpnInterface = "tun0"
	gateway := netip.MustParseAddr("10.2.0.1")
	internalIP := netip.MustParseAddr("10.2.0.2")
	portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
	client := &http.Client{}
	errPortForward := errors.New("TCP and UDP external ports differ: 45066 and 60808")
	// Delay of each attempt, doubling until the maximum, as the loop computes
	// it. The last attempt is the one giving up, so no delay is announced for
	// it and the ladder stops one entry before the attempts do.
	retryDelays := make([]time.Duration, maxRetryAttempts-1)
	retryDelay := defaultRetryDelay
	for i := range retryDelays {
		retryDelays[i] = retryDelay
		retryDelay = min(retryDelay*2, maxRetryDelay)
	}
	// Whole error logged for a failed attempt, naming the delay waited for and
	// how many attempts are left.
	attemptError := func(attempt int) string {
		return errPortForward.Error() + " - retrying in " + retryDelays[attempt-1].String() +
			fmt.Sprintf(" (attempt %d/%d)", attempt, maxRetryAttempts)
	}

	routing := NewMockRouting(ctrl)
	routing.EXPECT().VPNLocalGatewayIP(vpnInterface).Return(gateway, nil).Times(maxRetryAttempts)
	routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).Return(internalIP, nil).Times(maxRetryAttempts)
	logger := NewMockLogger(ctrl)
	portAllower := NewMockPortAllower(ctrl)
	portForwarder := NewMockPortForwarder(ctrl)
	objects := utils.PortForwardObjects{
		Logger:     logger,
		Gateway:    gateway,
		InternalIP: internalIP,
		Client:     client,
		PortsCount: 1,
	}

	logger.EXPECT().Info("starting").Times(maxRetryAttempts)
	portForwarder.EXPECT().PortForward(runningContext{}, objects).
		Return(nil, errPortForward).Times(maxRetryAttempts)
	// The first failure is sent back to the update caller, which logs it, and
	// the last one ends the run, so the loop logs the attempts in between.
	for attempt := 2; attempt < maxRetryAttempts; attempt++ {
		logger.EXPECT().Error(errorContaining{substring: attemptError(attempt)})
	}

	retryTimer := NewMocktimer(ctrl)
	ticks := make(chan time.Time)
	// The first maxRetryAttempts-1 failures arm a retry; the last one gives up
	// instead of waiting for another one, which no expectation covers, so a 31st
	// service start fails the test.
	retryTimer.EXPECT().C().Return(ticks).Times(maxRetryAttempts - 1)

	loop := NewLoop(settings.PortForwarding{
		Enabled:        new(true),
		Filepath:       &portFilepath,
		UpCommand:      new(""),
		DownCommand:    new(""),
		ListeningPorts: []uint16{0},
		PortsCount:     1,
	}, routing, client, portAllower, PublicIPRefresher(nil),
		logger, Cmder(nil), os.Getuid(), os.Getgid())
	// The delay the timer is armed with is not the one the loop logs, and a
	// mismatch would leave the test on the announced ladder while the loop waits
	// on another one. The loop is the only writer of the slice, and Stop waits for
	// the run goroutine to end before the test reads it back.
	var armedDelays []time.Duration
	loop.newTimer = func(delay time.Duration) timer {
		armedDelays = append(armedDelays, delay)
		return retryTimer
	}
	runError, err := loop.Start(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = loop.Stop() })

	vpnUp := Settings{
		VPNIsUp: new(true),
		Service: service.Settings{
			PortForwarder: portForwarder,
			Interface:     vpnInterface,
		},
	}
	err = loop.UpdateWith(vpnUp)
	require.ErrorContains(t, err, attemptError(1))

	// Every attempt is driven by an event and the test never sleeps, so the
	// two hours of waiting the delays announce never happen.
	for range maxRetryAttempts - 1 {
		expectTick(t, ticks)
	}

	var givenUpErr error
	select {
	case givenUpErr = <-runError:
	case <-hangContext(t).Done():
		t.Fatal("timed out waiting for the loop to give up on port forwarding")
	}
	assert.ErrorContains(t, givenUpErr,
		fmt.Sprintf("giving up after %d consecutive failed attempts", maxRetryAttempts))
	assert.ErrorIs(t, givenUpErr, errPortForward)

	err = loop.Stop()
	require.NoError(t, err)
	// The last failure gives up rather than wait, so the ladder stops one entry
	// before the attempts do.
	assert.Equal(t, retryDelays, armedDelays)
}

// Test_Loop_failedPortForwardGiveUpWithoutReader stops the loop of the give up
// test when nobody reads the error, as happens once the program took another
// shutdown path. The error is dropped rather than sent, so the run goroutine is
// not left wedged on a channel no one reads, which would stop waiting for it.
func Test_Loop_failedPortForwardGiveUpWithoutReader(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	const vpnInterface = "tun0"
	gateway := netip.MustParseAddr("10.2.0.1")
	internalIP := netip.MustParseAddr("10.2.0.2")
	portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
	client := &http.Client{}
	errPortForward := errors.New("TCP and UDP external ports differ: 45066 and 60808")

	routing := NewMockRouting(ctrl)
	routing.EXPECT().VPNLocalGatewayIP(vpnInterface).Return(gateway, nil).Times(maxRetryAttempts)
	routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).Return(internalIP, nil).Times(maxRetryAttempts)
	logger := NewMockLogger(ctrl)
	portAllower := NewMockPortAllower(ctrl)
	portForwarder := NewMockPortForwarder(ctrl)
	objects := utils.PortForwardObjects{
		Logger:     logger,
		Gateway:    gateway,
		InternalIP: internalIP,
		Client:     client,
		PortsCount: 1,
	}

	// The last attempt is the one giving up, and the error it ends the run with
	// is dropped for want of a reader: nothing else tells the test the attempt has
	// been made, and stopping the loop then would cancel the context of that
	// attempt while it is on its way to the forwarder.
	lastAttempt := make(chan struct{})
	logger.EXPECT().Info("starting").Times(maxRetryAttempts)
	portForwarder.EXPECT().PortForward(runningContext{}, objects).
		Return(nil, errPortForward).Times(maxRetryAttempts - 1)
	portForwarder.EXPECT().PortForward(runningContext{}, objects).
		DoAndReturn(func(_ context.Context, _ utils.PortForwardObjects) (map[uint16]uint16, error) {
			close(lastAttempt)
			return nil, errPortForward
		})
	// What the loop logs for each attempt is checked by the sibling tests, only
	// the count matters here: the first failure goes back to the update caller
	// and the last one is dropped with the give up.
	logger.EXPECT().Error(errorContaining{substring: errPortForward.Error()}).
		Times(maxRetryAttempts - 2)

	retryTimer := NewMocktimer(ctrl)
	ticks := make(chan time.Time)
	retryTimer.EXPECT().C().Return(ticks).Times(maxRetryAttempts - 1)

	loop := NewLoop(settings.PortForwarding{
		Enabled:        new(true),
		Filepath:       &portFilepath,
		UpCommand:      new(""),
		DownCommand:    new(""),
		ListeningPorts: []uint16{0},
		PortsCount:     1,
	}, routing, client, portAllower, PublicIPRefresher(nil),
		logger, Cmder(nil), os.Getuid(), os.Getgid())
	loop.newTimer = func(_ time.Duration) timer { return retryTimer }
	runErrorCh, err := loop.Start(t.Context())
	require.NoError(t, err)

	err = loop.UpdateWith(Settings{
		VPNIsUp: new(true),
		Service: service.Settings{
			PortForwarder: portForwarder,
			Interface:     vpnInterface,
		},
	})
	require.ErrorIs(t, err, errPortForward)

	for range maxRetryAttempts - 1 {
		expectTick(t, ticks)
	}
	select {
	case <-lastAttempt:
	case <-hangContext(t).Done():
		t.Fatal("last attempt was never made")
	}

	// The run goroutine has given up and no one reads its error, so stopping the
	// loop can only return if the send was not blocking.
	stopped := make(chan error)
	go func() { stopped <- loop.Stop() }()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-hangContext(t).Done():
		t.Fatal("timed out stopping a loop which gave up with no reader for its error")
	}
	// Given up errors are dropped, none is left waiting for a reader.
	assert.Zero(t, len(runErrorCh))
}

// Test_Loop_failedPortForwardRetryDelayReset checks when the retry delay and
// the consecutive failure count go back to their start, so a failing port
// forwarding is retried at the default delay when there is a reason to be, and
// is not when a service crashes as fast as it started. Five attempts run, the
// update asking for the first one and the retry timer for the four others:
// 1 and 2 fail and double the delay,
// 3 succeeds, runs for a while and crashes,
// 4 fails, with a delay depending on how long the service of the attempt 3 ran,
// 5 fails as well, since an update reset the delay before asking for it, and
// sent back the retry the attempt 4 had scheduled.
func Test_Loop_failedPortForwardRetryDelayReset(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// stableRun is true when the service of the attempt 3 reaches
		// [stableServiceRunTime] before its keep alive call fails, which makes
		// the loop forget the failures of the attempts 1 and 2. The fake clock
		// of the test advances the run time, so no test waits for minutes.
		stableRun bool
		// delays are the retry delays announced and armed for each of the five
		// failures. The crash of the attempt 3 is the third entry: it keeps
		// doubling after an immediate crash, and goes back to the default delay
		// once the service has run for long enough.
		delays []time.Duration
	}{
		"crash_asap_keeps_the_backoff": {
			stableRun: false,
			delays: []time.Duration{
				5 * time.Second, 10 * time.Second, // attempts 1 and 2
				20 * time.Second, // crash of the attempt 3
				40 * time.Second, // attempt 4
				5 * time.Second,  // attempt 5, after the update reset
			},
		},
		"crash_after_a_stable_run_resets_the_backoff": {
			stableRun: true,
			delays: []time.Duration{
				5 * time.Second, 10 * time.Second, // attempts 1 and 2
				5 * time.Second,  // crash of the attempt 3, stable run
				10 * time.Second, // attempt 4, counting from the crash again
				5 * time.Second,  // attempt 5, after the update reset
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)

			const vpnInterface = "tun0"
			const forwardedPort = uint16(45066)
			gateway := netip.MustParseAddr("10.2.0.1")
			internalIP := netip.MustParseAddr("10.2.0.2")
			portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
			client := &http.Client{}
			errPortForward := errors.New("TCP and UDP external ports differ: 45066 and 60808")
			errKeepPort := errors.New("port mapping expired")
			// Part of the error logged with the retry delay, whatever wrapped it
			// on the way from the port forwarder up to the loop. The attempt
			// count is not part of it, the give up test checking it instead.
			retryError := func(failed error, retryDelay time.Duration) string {
				return failed.Error() + " - retrying in " + retryDelay.String()
			}

			// The run time of a service is measured on a clock the test
			// advances by hand, so the stable run of one case is simulated
			// without either case waiting for anything.
			clock := newFakeClock()

			const attempts = 5
			routing := NewMockRouting(ctrl)
			routing.EXPECT().VPNLocalGatewayIP(vpnInterface).Return(gateway, nil).Times(attempts)
			routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).Return(internalIP, nil).Times(attempts)
			logger := NewMockLogger(ctrl)
			portAllower := NewMockPortAllower(ctrl)
			portForwarder := NewMockPortForwarder(ctrl)
			objects := utils.PortForwardObjects{
				Logger:     logger,
				Gateway:    gateway,
				InternalIP: internalIP,
				Client:     client,
				PortsCount: 1,
			}

			logger.EXPECT().Info("starting").Times(attempts)
			// One expectation per attempt, in the order they run: gomock consumes
			// the expectations of identical arguments in declaration order.
			portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(nil, errPortForward)
			portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(nil, errPortForward)
			portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(map[uint16]uint16{forwardedPort: forwardedPort}, nil)
			portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(nil, errPortForward)
			portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(nil, errPortForward)

			// The failure of the attempt 1 goes back to the update caller, which
			// logs it, so the loop logs the failure of the attempt 2.
			logger.EXPECT().Error(errorContaining{substring: retryError(errPortForward, testCase.delays[1])})
			// Logged by the loop when it receives the keep alive failure of the
			// attempt 3, and waited for before driving the retry it schedules, so
			// the crash is not mistaken for the attempt 4 and their order is not
			// left to the scheduler.
			crashLogged := make(chan struct{})
			logger.EXPECT().Error(errorContaining{substring: retryError(errKeepPort, testCase.delays[2])}).
				DoAndReturn(func(_ string) {
					close(crashLogged)
				})
			logger.EXPECT().Error(errorContaining{substring: retryError(errPortForward, testCase.delays[3])})

			// What the successful attempt 3 does, and cleans up after when the
			// keep alive call fails. The clock is advanced in that call, the
			// latest point where the run time of the service can still be told
			// from the time the loop measured when the service started.
			logger.EXPECT().Info("port forwarded is 45066")
			portAllower.EXPECT().SetAllowedPort(runningContext{}, forwardedPort, vpnInterface).Return(nil)
			logger.EXPECT().Info("writing port file " + portFilepath)
			portForwarder.EXPECT().KeepPortForward(runningContext{}, objects).
				DoAndReturn(func(_ context.Context, _ utils.PortForwardObjects) error {
					if testCase.stableRun {
						clock.Advance(stableServiceRunTime)
					}
					return errKeepPort
				})
			portAllower.EXPECT().RemoveAllowedPort(context.Background(), forwardedPort).Return(nil)
			logger.EXPECT().Info("clearing port file " + portFilepath)

			retryTimer := NewMocktimer(ctrl)
			ticks := make(chan time.Time)
			// Armed by each of the five failures.
			retryTimer.EXPECT().C().Return(ticks).Times(attempts)
			// Twice: the update below supersedes the retry pending from the attempt 4
			// (registered before it, which is what makes the order deterministic), and
			// the loop is stopped with the retry of the attempt 5 still pending.
			retryTimer.EXPECT().Stop().Times(2)

			loop := NewLoop(settings.PortForwarding{
				Enabled:        new(true),
				Filepath:       &portFilepath,
				UpCommand:      new(""),
				DownCommand:    new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			}, routing, client, portAllower, PublicIPRefresher(nil), logger,
				Cmder(nil), os.Getuid(), os.Getgid())
			loop.now = clock.Now
			// The delay the timer is armed with is not the one the loop logs, and
			// a mismatch would leave the test on the announced ladder while the
			// loop waits on another one. The loop is the only writer of the slice,
			// and Stop waits for the run goroutine to end before the test reads it
			// back.
			var armedDelays []time.Duration
			loop.newTimer = func(duration time.Duration) timer {
				armedDelays = append(armedDelays, duration)
				return retryTimer
			}
			_, err := loop.Start(t.Context())
			require.NoError(t, err)
			t.Cleanup(func() { _ = loop.Stop() })

			vpnUp := Settings{
				VPNIsUp: new(true),
				Service: service.Settings{
					PortForwarder: portForwarder,
					Interface:     vpnInterface,
				},
			}
			err = loop.UpdateWith(vpnUp)
			require.ErrorContains(t, err, retryError(errPortForward, testCase.delays[0]))

			// Attempts 2 and 3, the later one succeeding and then crashing.
			for range 2 {
				expectTick(t, ticks)
			}

			// The crash of the attempt 3 schedules the retry driving the attempt
			// 4, instead of restarting the service right away.
			expectWait(t, crashLogged, "the keep alive failure to be logged")
			expectTick(t, ticks)

			// The update arrives while the retry of the attempt 4 is pending, and
			// the error of the attempt 5 it triggers goes back to the caller.
			portForwarder.EXPECT().Name().Return(providers.Protonvpn) // settings validation
			err = loop.UpdateWith(vpnUp)
			require.ErrorContains(t, err, retryError(errPortForward, testCase.delays[4]))

			err = loop.Stop()
			require.NoError(t, err)
			assert.Equal(t, testCase.delays, armedDelays)
		})
	}
}

// Test_Loop_SetPortsForwarded checks the ports of the running service are
// replaced, and that the call says there is nothing to replace the ports on
// while no service runs, which the HTTP handler answers with a status telling
// the client to try again later.
func Test_Loop_SetPortsForwarded(t *testing.T) {
	t.Parallel()

	const forwardedPort = uint16(45066)

	t.Run("no_service_running", func(t *testing.T) {
		t.Parallel()

		loop := &Loop{}

		err := loop.SetPortsForwarded([]uint16{forwardedPort})

		assert.ErrorIs(t, err, ErrServiceNotRunning)
	})

	t.Run("service_running", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		runCtx := t.Context()
		runningService := NewMockService(ctrl)
		runningService.EXPECT().SetPortsForwarded(runCtx, []uint16{forwardedPort}).Return(nil)

		loop := &Loop{}
		loop.runCtx = runCtx
		loop.setService(runningService)

		err := loop.SetPortsForwarded([]uint16{forwardedPort})

		require.NoError(t, err)
	})
}

// Test_Loop_UpdateWith checks [Loop.UpdateWith] whatever the run loop is busy
// with: an update asked once the loop has stopped is answered at once instead of
// waiting for a run which is over, and the VPN going down interrupts the first
// port forward of the service being started, which otherwise waits for minutes
// for a gateway which does not answer.
func Test_Loop_UpdateWith(t *testing.T) {
	t.Parallel()

	t.Run("loop_stopped", func(t *testing.T) {
		t.Parallel()

		portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
		// The loop starts with the VPN down, so the port forwarding service is
		// never enabled and none of the injected objects is ever used.
		loop := NewLoop(settings.PortForwarding{
			Enabled:        new(true),
			Filepath:       &portFilepath,
			UpCommand:      new(""),
			DownCommand:    new(""),
			ListeningPorts: []uint16{0},
			PortsCount:     1,
		}, Routing(nil), (*http.Client)(nil), PortAllower(nil),
			PublicIPRefresher(nil), Logger(nil), Cmder(nil), os.Getuid(), os.Getgid())

		_, err := loop.Start(t.Context())
		require.NoError(t, err)
		// Stopped even if an assertion below fails this goroutine and leaves the
		// run context alive. A second stop is a no-op.
		t.Cleanup(func() { _ = loop.Stop() })

		err = loop.Stop()
		require.NoError(t, err)

		// Stopping the loop cancels the context every waiting UpdateWith call
		// listens on, and no update can be done anymore.
		err = loop.UpdateWith(Settings{VPNIsUp: new(true)})
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("vpn_down_during_the_first_port_forward", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)

		const vpnInterface = "tun0"
		gateway := netip.MustParseAddr("10.2.0.1")
		internalIP := netip.MustParseAddr("10.2.0.2")
		portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
		client := &http.Client{}

		routing := NewMockRouting(ctrl)
		logger := NewMockLogger(ctrl)
		portForwarder := NewMockPortForwarder(ctrl)
		objects := utils.PortForwardObjects{
			Logger:     logger,
			Gateway:    gateway,
			InternalIP: internalIP,
			Client:     client,
			PortsCount: 1,
		}
		// The gateway of the VPN server never answers, so the first port forward
		// waits for as long as the service gives it, which is minutes, and the loop
		// takes no update before the service it starts has been started.
		routing.EXPECT().VPNLocalGatewayIP(vpnInterface).Return(gateway, nil).Times(2)
		routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).Return(internalIP, nil).Times(2)
		logger.EXPECT().Info("starting").Times(2)
		forwardStarted := make(chan struct{})
		portForwarder.EXPECT().PortForward(runningContext{}, objects).Times(2).
			DoAndReturn(func(ctx context.Context, _ utils.PortForwardObjects) (map[uint16]uint16, error) {
				forwardStarted <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			})
		// The VPN down update is validated with the settings the loop holds, the
		// tunnel being up at that point, which asks for the port forwarder name.
		portForwarder.EXPECT().Name().Return(providers.Protonvpn).Times(2)

		loop := NewLoop(settings.PortForwarding{
			Enabled:        new(true),
			Filepath:       &portFilepath,
			UpCommand:      new(""),
			DownCommand:    new(""),
			ListeningPorts: []uint16{0},
			PortsCount:     1,
		}, routing, client, PortAllower(nil), PublicIPRefresher(nil),
			logger, Cmder(nil), os.Getuid(), os.Getgid())

		_, err := loop.Start(t.Context())
		require.NoError(t, err)
		// Stopped even if an assertion below fails this goroutine and leaves the
		// run context alive. A second stop is a no-op.
		t.Cleanup(func() { _ = loop.Stop() })

		vpnUp := Settings{
			VPNIsUp: new(true),
			Service: service.Settings{
				PortForwarder: portForwarder,
				Interface:     vpnInterface,
			},
		}
		// The two rounds check a service started after the VPN went down is armed
		// for it too: the loop arms a fresh context per service started, and has
		// nothing to re-arm once the VPN is up again.
		for range 2 {
			// Asking for port forwarding blocks until the service has started, which
			// never happens while the gateway does not answer.
			upUpdateErr := updateInBackground(loop, vpnUp)
			expectWait(t, forwardStarted, "the first port forward to begin")

			// The VPN going down must not wait for that port forward to give up on
			// its own: the update interrupts it, and the loop answers it with a
			// service disabled for as long as the tunnel is down.
			downErr := expectAnswer(t, updateInBackground(loop,
				Settings{VPNIsUp: new(false)}), "the VPN down update to be answered")
			require.NoError(t, downErr)

			// The update asking for port forwarding is answered too, and not left
			// waiting for a service which never starts.
			upErr := expectAnswer(t, upUpdateErr, "the port forwarding update to be answered")
			assert.ErrorIs(t, upErr, errAbortedVPNDown)
		}

		// The service the loop keeps is the disabled one: it forwards no port, and
		// neither the firewall nor the port file were ever touched, since both
		// happen once the first port forward has answered.
		assert.Empty(t, loop.GetPortsForwarded())
		err = loop.Stop()
		require.NoError(t, err)
	})
}

// updateInBackground asks for an update from a goroutine of its own, and gives
// back the channel the error it comes back with is carried on, so the wait on it
// can be bounded by [expectAnswer] rather than by the test binary timeout.
func updateInBackground(loop *Loop, update Settings) (updateErr <-chan error) {
	// Buffered, so the goroutine is not left blocked on the send when the test
	// fails before reading the answer.
	errCh := make(chan error, 1)
	go func() { errCh <- loop.UpdateWith(update) }()
	return errCh
}

// expectAnswer waits for the answer of an update, on the same watchdog as
// [expectWait], so a loop which keeps a caller waiting fails with a message
// naming the update instead of running until the test binary times out.
func expectAnswer(t *testing.T, updateErr <-chan error, description string) (err error) {
	t.Helper()
	select {
	case err = <-updateErr:
		return err
	case <-hangContext(t).Done():
		t.Fatalf("timed out waiting for %s", description)
		return nil
	}
}

// Test_Loop_askAbortStart checks which service start an interruption asked for by
// [Loop.UpdateWith] reaches. The run goroutine arms one interruption per service
// start, and the loop is between two arms for as long as it takes to stop the
// previous service, so an interruption asked for then waits for the next arm
// rather than being lost.
func Test_Loop_askAbortStart(t *testing.T) {
	t.Parallel()

	t.Run("ask_before_any_arm_reaches_the_next_start", func(t *testing.T) {
		t.Parallel()

		loop := &Loop{}
		runCtx, cancelRun := context.WithCancel(t.Context())
		t.Cleanup(cancelRun)

		loop.askAbortStart()
		vpnDown, standDown := loop.armStartAbort(runCtx)
		t.Cleanup(standDown)

		assert.ErrorIs(t, context.Cause(vpnDown), errAbortedVPNDown)
	})

	t.Run("ask_while_a_start_is_armed_reaches_it", func(t *testing.T) {
		t.Parallel()

		loop := &Loop{}
		runCtx, cancelRun := context.WithCancel(t.Context())
		t.Cleanup(cancelRun)

		vpnDown, standDown := loop.armStartAbort(runCtx)
		t.Cleanup(standDown)
		loop.askAbortStart()

		assert.ErrorIs(t, context.Cause(vpnDown), errAbortedVPNDown)
	})

	t.Run("ask_is_spent_by_the_start_it_reached", func(t *testing.T) {
		t.Parallel()

		loop := &Loop{}
		runCtx, cancelRun := context.WithCancel(t.Context())
		t.Cleanup(cancelRun)

		loop.askAbortStart()
		firstDown, standDownFirst := loop.armStartAbort(runCtx)
		t.Cleanup(standDownFirst)
		vpnDown, standDown := loop.armStartAbort(runCtx)
		t.Cleanup(standDown)

		assert.ErrorIs(t, context.Cause(firstDown), errAbortedVPNDown)
		assert.NoError(t, vpnDown.Err())
	})

	t.Run("no_ask_leaves_the_armed_start_alone", func(t *testing.T) {
		t.Parallel()

		loop := &Loop{}
		runCtx, cancelRun := context.WithCancel(t.Context())
		t.Cleanup(cancelRun)

		vpnDown, standDown := loop.armStartAbort(runCtx)
		t.Cleanup(standDown)

		assert.NoError(t, vpnDown.Err())
	})
}

// Test_Loop_publicIPRefresh checks when the loop asks the public IP loop for the
// public IP information of the VPN server again. The port forwarded is handed out
// by the session the gateway of the VPN server keeps, and a session which moved
// hands out another port and has another exit IP: the one the control server
// answers with, and the one fetched when the tunnel went up. Only a provider
// comparing the port it asked the gateway to keep with the port the gateway
// answers with reports [protonvpn.ErrPortForwardedChange], which is what tells a
// stale answer of issue 3555 apart from a restart of a working port forwarding -
// the forwarded port is the new one there, the public IP the old one.
func Test_Loop_publicIPRefresh(t *testing.T) { //nolint:gocognit
	t.Parallel()

	errPortChanged := fmt.Errorf(
		"%w: TCP external port requested as 45066 but received 61360",
		protonvpn.ErrPortForwardedChange,
	)

	testCases := map[string]struct {
		// services is the number of services which forward ports: the one the VPN
		// going up starts, one per crash-driven restart, one per update-driven
		// restart, and the one the VPN going up again starts. The service the
		// VPN-going-down update starts forwards no port, and is not counted.
		services uint8
		// stopped is the number of services which log being stopped. A service which
		// crashed has cleaned itself up already, and a disabled service never
		// started, so neither of them says anything.
		stopped uint8
		// crashes is the number of times the keep alive call fails while the tunnel
		// stays up, each failure followed by a restart the retry timer drives.
		crashes uint8
		// keepPortError is what the keep alive call fails with, and is only of
		// interest when it tells the port forwarded changed.
		keepPortError error
		// restartedByUpdate is true when an accepted update restarts the service
		// which was forwarding ports, as the control server does.
		restartedByUpdate bool
		// vpnDownThenUp is true when the VPN goes down and up again at the end.
		vpnDownThenUp bool
		// refreshError is what the public IP loop answers with, when it fails.
		refreshError error
		// refreshCanceledByStop is true when the loop is stopped while the public IP
		// information is in flight, which makes the refresher answer with the end of
		// the run rather than with a failure.
		refreshCanceledByStop bool
		// refreshes is the number of times the loop asks for the public IP
		// information again.
		refreshes uint8
	}{
		"first_service_of_a_tunnel_session": {
			services: 1,
			stopped:  1,
		},
		"keep_alive_failure_without_a_port_change": {
			services:      2,
			stopped:       1,
			crashes:       1,
			keepPortError: errors.New("adding TCP port mapping: gateway is not responding"),
		},
		"external_port_changed": {
			services:      2,
			stopped:       1,
			crashes:       1,
			keepPortError: errPortChanged,
			refreshes:     1,
		},
		"external_port_changed_twice": {
			services:      3,
			stopped:       1,
			crashes:       2,
			keepPortError: errPortChanged,
			refreshes:     2,
		},
		"working_service_restarted_by_the_control_server": {
			services:          2,
			stopped:           2,
			restartedByUpdate: true,
		},
		"vpn_going_down_and_up_again": {
			services:      2,
			stopped:       2,
			vpnDownThenUp: true,
		},
		"refresh_failure_is_logged": {
			services:      2,
			stopped:       1,
			crashes:       1,
			keepPortError: errPortChanged,
			refreshError:  errors.New("no public ip source answered"),
			refreshes:     1,
		},
		"refresh_canceled_with_the_run": {
			services:              1,
			crashes:               1,
			keepPortError:         errPortChanged,
			refreshes:             1,
			refreshCanceledByStop: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			const vpnInterface = "tun0"
			const forwardedPort = uint16(45066)
			gateway := netip.MustParseAddr("10.2.0.1")
			internalIP := netip.MustParseAddr("10.2.0.2")
			portFilepath := filepath.Join(t.TempDir(), "forwarded_port")
			client := &http.Client{}

			services := int(testCase.services)
			crashes := int(testCase.crashes)
			refreshes := int(testCase.refreshes)

			routing := NewMockRouting(ctrl)
			routing.EXPECT().VPNLocalGatewayIP(vpnInterface).Return(gateway, nil).Times(services)
			routing.EXPECT().AssignedIP(vpnInterface, netlink.FamilyV4).Return(internalIP, nil).Times(services)
			logger := NewMockLogger(ctrl)
			portAllower := NewMockPortAllower(ctrl)
			portForwarder := NewMockPortForwarder(ctrl)
			refresher := NewMockPublicIPRefresher(ctrl)
			objects := utils.PortForwardObjects{
				Logger:     logger,
				Gateway:    gateway,
				InternalIP: internalIP,
				Client:     client,
				PortsCount: 1,
			}

			// Every signal channel is sized for the exact number of signals expected,
			// so a sender never blocks on a reader which moved on, and a signal too
			// many is reported by the mock it comes from rather than by a hang.
			keepPortStarted := make(chan struct{}, services)
			crashRequest := make(chan struct{})
			crashLogged := make(chan struct{}, crashes)
			refreshed := make(chan struct{}, refreshes)

			logger.EXPECT().Info("starting").Times(services)
			portForwarder.EXPECT().PortForward(runningContext{}, objects).
				Return(map[uint16]uint16{forwardedPort: forwardedPort}, nil).
				Times(services)
			logger.EXPECT().Info("port forwarded is 45066").Times(services)
			portAllower.EXPECT().SetAllowedPort(runningContext{}, forwardedPort, vpnInterface).Return(nil).Times(services)
			logger.EXPECT().Info("writing port file " + portFilepath).Times(services)
			// The keep alive call is what tells the test the service is up, and it
			// blocks until the test asks it to fail or the loop stops the service.
			// Nothing is asked of a service before it started: the call would then be
			// made with a context canceled already, which the runningContext matcher
			// refuses, and the service would never be told it can stop.
			portForwarder.EXPECT().KeepPortForward(runningContext{}, objects).
				DoAndReturn(func(ctx context.Context, _ utils.PortForwardObjects) error {
					keepPortStarted <- struct{}{}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-crashRequest:
						return testCase.keepPortError
					}
				}).Times(services)
			if crashes > 0 {
				logger.EXPECT().
					Error(errorContaining{substring: "keeping port forwarded: " + testCase.keepPortError.Error()}).
					DoAndReturn(func(string) { crashLogged <- struct{}{} }).
					Times(crashes)
			}
			// A service which crashed cleaned up after itself already, and the loop
			// stops the live service it leaves behind.
			portAllower.EXPECT().RemoveAllowedPort(context.Background(), forwardedPort).Return(nil).Times(services)
			logger.EXPECT().Info("clearing port file " + portFilepath).Times(services)
			logger.EXPECT().Info("stopping").Times(int(testCase.stopped))

			refresher.EXPECT().RunOnce(runningContext{}).
				DoAndReturn(func(ctx context.Context) error {
					refreshed <- struct{}{}
					if testCase.refreshCanceledByStop {
						<-ctx.Done()
						return ctx.Err()
					}
					return testCase.refreshError
				}).Times(refreshes)
			// Sized for the single failure the test drives, and read back before the
			// loop stops: once the run is over the loop keeps a refresh failure to
			// itself, and the line would never be logged.
			warnLogged := make(chan struct{}, 1)
			if testCase.refreshError != nil {
				logger.EXPECT().Warn("refreshing public IP information: " + testCase.refreshError.Error()).
					DoAndReturn(func(string) { warnLogged <- struct{}{} })
			}

			retryTimer := NewMocktimer(ctrl)
			ticks := make(chan time.Time)
			retryTimer.EXPECT().C().Return(ticks).Times(crashes)
			if testCase.refreshCanceledByStop {
				// The loop never reads the timer it armed for the crash, since it is
				// stopped while it waits for the public IP information, and gives the
				// timer up on the way out.
				retryTimer.EXPECT().Stop()
			}

			loop := NewLoop(settings.PortForwarding{
				Enabled:        new(true),
				Filepath:       &portFilepath,
				UpCommand:      new(""),
				DownCommand:    new(""),
				ListeningPorts: []uint16{0},
				PortsCount:     1,
			}, routing, client, portAllower, refresher, logger, nil, os.Getuid(), os.Getgid())
			// The retry a crash schedules is driven by the test, so nothing sleeps,
			// and the delay reached is not what is checked here.
			loop.newTimer = func(time.Duration) timer { return retryTimer }

			_, err := loop.Start(t.Context())
			require.NoError(t, err)
			// Stopped even if an assertion below fails this goroutine and leaves the
			// run context alive. A second stop is a no-op.
			t.Cleanup(func() { _ = loop.Stop() })

			vpnUp := Settings{
				VPNIsUp: new(true),
				Service: service.Settings{
					PortForwarder: portForwarder,
					Interface:     vpnInterface,
				},
			}
			err = loop.UpdateWith(vpnUp)
			require.NoError(t, err)
			expectWait(t, keepPortStarted, "the port forwarded to be kept")

			for range crashes {
				crashRequest <- struct{}{}
				expectWait(t, crashLogged, "the keep alive failure to be booked")
				// The port forwarded changed is what the crash report says, and the answer
				// is asked for right away, before the retry delay is waited on.
				if refreshes > 0 {
					expectWait(t, refreshed, "the public IP information to be asked for again")
					if testCase.refreshError != nil {
						expectWait(t, warnLogged, "the refresh failure to be logged")
					}
				}
				if testCase.refreshCanceledByStop {
					break
				}
				expectTick(t, ticks)
				expectWait(t, keepPortStarted, "the port forwarded to be kept")
			}

			if testCase.refreshCanceledByStop {
				// The loop is parked on the public IP information, and stopping it is what
				// releases the call: the restart the crash armed never happens, and nothing
				// is logged for an answer telling about the shutdown itself.
				err = loop.Stop()
				require.NoError(t, err)
				return
			}

			if testCase.restartedByUpdate {
				// The control server asking for the ports again restarts a service which
				// forwards ports, without the gateway session moving. The update is
				// validated as the program is up, and the port forwarder name is asked for.
				portForwarder.EXPECT().Name().Return(providers.Protonvpn)
				err = loop.UpdateWith(vpnUp)
				require.NoError(t, err)
				expectWait(t, keepPortStarted, "the port forwarded to be kept")
			}

			if testCase.vpnDownThenUp {
				portForwarder.EXPECT().Name().Return(providers.Protonvpn) // settings validation
				err = loop.UpdateWith(Settings{
					VPNIsUp: new(false),
					Service: service.Settings{
						PortForwarder: portForwarder,
						Interface:     vpnInterface,
					},
				})
				require.NoError(t, err)
				// Back up. The service is the first of a new tunnel session, which the VPN
				// loop takes care of the public IP information for, so the loop asks for
				// none. The update is validated as if the program was starting, and the
				// port forwarder name is not asked for.
				err = loop.UpdateWith(vpnUp)
				require.NoError(t, err)
				expectWait(t, keepPortStarted, "the port forwarded to be kept")
			}

			err = loop.Stop()
			require.NoError(t, err)
		})
	}
}
