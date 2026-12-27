package vpn

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/backoff"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/loopstate"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/vpn/state"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_isPMTUDEnabled(t *testing.T) {
	t.Parallel()

	const customMTU = uint32(1280)

	testCases := map[string]struct {
		settings settings.VPN
		enabled  bool
	}{
		"amneziawg_default_mtu": {
			settings: settings.VPN{
				Type: vpn.AmneziaWg,
				AmneziaWg: settings.AmneziaWg{
					Wireguard: settings.Wireguard{MTU: new(uint32(0))},
				},
			},
			enabled: true,
		},
		"amneziawg_custom_mtu": {
			settings: settings.VPN{
				Type: vpn.AmneziaWg,
				AmneziaWg: settings.AmneziaWg{
					Wireguard: settings.Wireguard{MTU: new(customMTU)},
				},
			},
		},
		"openvpn": {
			settings: settings.VPN{Type: vpn.OpenVPN},
			enabled:  true,
		},
		"wireguard_default_mtu": {
			settings: settings.VPN{
				Type:      vpn.Wireguard,
				Wireguard: settings.Wireguard{MTU: new(uint32(0))},
			},
			enabled: true,
		},
		"wireguard_custom_mtu": {
			settings: settings.VPN{
				Type:      vpn.Wireguard,
				Wireguard: settings.Wireguard{MTU: new(customMTU)},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enabled := isPMTUDEnabled(testCase.settings)

			assert.Equal(t, testCase.enabled, enabled)
		})
	}
}

type stubHealthChecker struct {
	setConfigCalls atomic.Int32
	startCalls     atomic.Int32
	stopCalls      atomic.Int32
}

func (s *stubHealthChecker) SetConfig(_ []string, _ []netip.Addr, _ string, _ bool) {
	s.setConfigCalls.Add(1)
}

func (s *stubHealthChecker) Start(_ context.Context) (<-chan error, error) {
	s.startCalls.Add(1)
	return make(chan error), nil
}

func (s *stubHealthChecker) Stop() error {
	s.stopCalls.Add(1)
	return nil
}

type stubHealthServer struct {
	setErrorCalls atomic.Int32
}

func (s *stubHealthServer) SetError(_ error) {
	s.setErrorCalls.Add(1)
}

type stubDNSLoop struct {
	onInternetCalled chan struct{}
}

func (s *stubDNSLoop) OnInternet(_ context.Context) {
	if s.onInternetCalled != nil {
		close(s.onInternetCalled)
	}
}

func (s *stubDNSLoop) GetSettings() settings.DNS { return settings.DNS{} }

func Test_Loop_waitForStartupDelay(t *testing.T) {
	t.Parallel()

	const startupDelay = 5 * time.Second

	testCases := map[string]struct {
		startupDelay    *time.Duration
		cancelBefore    bool
		cancelWhileWait bool
		expectedResult  bool
		expectStopTimer bool
	}{
		"zero_delay_active_context": {
			startupDelay:   new(time.Duration(0)),
			expectedResult: true,
		},
		"zero_delay_canceled_context": {
			startupDelay:   new(time.Duration(0)),
			cancelBefore:   true,
			expectedResult: false,
		},
		"nonzero_delay_timer_fires": {
			startupDelay:   new(startupDelay),
			expectedResult: true,
		},
		"nonzero_delay_canceled_while_waiting": {
			startupDelay:    new(startupDelay),
			cancelWhileWait: true,
			expectedResult:  false,
			expectStopTimer: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if testCase.cancelBefore {
				cancel()
			}

			timerCh := make(chan time.Time)
			timerArmed := make(chan struct{})
			var timerStopped atomic.Bool

			loop := &Loop{
				healthSettings: settings.Health{
					StartupDelay: testCase.startupDelay,
				},
				logger: log.New(log.SetWriters(io.Discard)),
				newTimer: func(_ time.Duration) (<-chan time.Time, func() bool) {
					close(timerArmed)
					return timerCh, func() bool {
						timerStopped.Store(true)
						return true
					}
				},
			}

			resultCh := make(chan bool)
			go func() {
				resultCh <- loop.waitForStartupDelay(ctx)
			}()

			if testCase.startupDelay != nil && *testCase.startupDelay > 0 {
				<-timerArmed
				if testCase.cancelWhileWait {
					cancel()
				} else {
					timerCh <- time.Time{}
				}
			}

			completed := <-resultCh
			assert.Equal(t, testCase.expectedResult, completed)
			assert.Equal(t, testCase.expectStopTimer, timerStopped.Load())
		})
	}
}

func Test_Loop_collectHealthErrors(t *testing.T) {
	t.Parallel()

	const (
		initialBackoff = 15 * time.Second
		maxBackoff     = 5 * time.Minute
	)

	testCases := map[string]struct {
		cancelContext bool
	}{
		"closes_done_before_restart_backoff": {},
		"stops_checker_on_context_cancel": {
			cancelContext: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			startCh := make(chan struct{})
			runningCh := make(chan models.LoopStatus)
			stopCh := make(chan struct{})
			stoppedCh := make(chan struct{})
			statusManager := loopstate.New(constants.Running, startCh, runningCh, stopCh, stoppedCh)

			healthChecker := &stubHealthChecker{}
			healthServer := &stubHealthServer{}
			timerCh := make(chan time.Time)
			timerArmed := make(chan time.Duration)
			var timerStopped atomic.Bool

			loop := &Loop{
				statusManager: statusManager,
				healthSettings: settings.Health{
					RestartVPN: new(true),
				},
				healthChecker: healthChecker,
				healthServer:  healthServer,
				logger:        log.New(log.SetWriters(io.Discard)),
				backoff:       backoff.New(initialBackoff, maxBackoff, 0),
				newTimer: func(duration time.Duration) (<-chan time.Time, func() bool) {
					timerArmed <- duration
					return timerCh, func() bool {
						timerStopped.Store(true)
						return true
					}
				},
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			done := make(chan struct{})
			healthErrCh := make(chan error)
			collectFinished := make(chan struct{})
			go func() {
				defer close(collectFinished)
				loop.collectHealthErrors(ctx, t.Context(), done, healthErrCh)
			}()

			if testCase.cancelContext {
				cancel()
				<-done
				<-collectFinished
				assert.Equal(t, int32(1), healthChecker.stopCalls.Load())
				return
			}

			go func() {
				<-stopCh
				stoppedCh <- struct{}{}
			}()

			healthErrCh <- errors.New("healthcheck failed")

			// done MUST close right after healthChecker.Stop(), while restartVPN is still waiting on backoff.
			<-done
			assert.Equal(t, int32(1), healthChecker.stopCalls.Load())

			backoffDuration := <-timerArmed
			assert.Equal(t, initialBackoff, backoffDuration)

			outcome, err := loop.ApplyStatus(t.Context(), constants.Stopped)
			require.NoError(t, err)
			assert.Equal(t, "already stopped", outcome)

			<-collectFinished
			assert.True(t, timerStopped.Load())
			assert.Equal(t, constants.Stopped, loop.GetStatus())
		})
	}
}

func Test_Loop_restartVPN(t *testing.T) {
	t.Parallel()

	const (
		initialBackoff = 15 * time.Second
		maxBackoff     = 5 * time.Minute
	)

	testCases := map[string]struct {
		initialStatus   models.LoopStatus
		expectTimer     bool
		duringBackoff   func(t *testing.T, loop *Loop, timerCh chan<- time.Time)
		handleLoopStart bool
		expectedStatus  models.LoopStatus
		expectTimerStop bool
	}{
		"restarts_after_backoff_timer": {
			initialStatus:   constants.Running,
			expectTimer:     true,
			handleLoopStart: true,
			duringBackoff: func(_ *testing.T, _ *Loop, timerCh chan<- time.Time) {
				timerCh <- time.Time{}
			},
			expectedStatus: constants.Running,
		},
		"aborts_when_already_crashed": {
			initialStatus:  constants.Crashed,
			expectTimer:    false,
			expectedStatus: constants.Crashed,
		},
		"canceled_by_explicit_stop_during_backoff": {
			initialStatus: constants.Running,
			expectTimer:   true,
			duringBackoff: func(t *testing.T, loop *Loop, _ chan<- time.Time) {
				outcome, err := loop.ApplyStatus(t.Context(), constants.Stopped)
				require.NoError(t, err)
				assert.Equal(t, "already stopped", outcome)
			},
			expectedStatus:  constants.Stopped,
			expectTimerStop: true,
		},
		"canceled_by_settings_change_during_backoff": {
			initialStatus:   constants.Running,
			expectTimer:     true,
			handleLoopStart: true,
			duringBackoff: func(t *testing.T, loop *Loop, _ chan<- time.Time) {
				outcome := loop.SetSettings(t.Context(), settings.VPN{Type: vpn.OpenVPN})
				assert.Equal(t, constants.Running.String(), outcome)
			},
			expectedStatus:  constants.Running,
			expectTimerStop: true,
		},
		"unchanged_settings_do_not_cancel_backoff": {
			initialStatus:   constants.Running,
			expectTimer:     true,
			handleLoopStart: true,
			duringBackoff: func(t *testing.T, loop *Loop, timerCh chan<- time.Time) {
				outcome := loop.SetSettings(t.Context(), settings.VPN{Type: vpn.Wireguard})
				assert.Equal(t, "settings left unchanged", outcome)
				timerCh <- time.Time{}
			},
			expectedStatus: constants.Running,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			startCh := make(chan struct{})
			runningCh := make(chan models.LoopStatus)
			stopCh := make(chan struct{})
			stoppedCh := make(chan struct{})
			statusManager := loopstate.New(testCase.initialStatus, startCh, runningCh, stopCh, stoppedCh)

			timerCh := make(chan time.Time)
			timerArmed := make(chan time.Duration)
			var timerCalls atomic.Int32
			var timerStopped atomic.Bool

			loop := &Loop{
				statusManager: statusManager,
				logger:        log.New(log.SetWriters(io.Discard)),
				backoff:       backoff.New(initialBackoff, maxBackoff, 0),
				newTimer: func(duration time.Duration) (<-chan time.Time, func() bool) {
					timerCalls.Add(1)
					timerArmed <- duration
					return timerCh, func() bool {
						timerStopped.Store(true)
						return true
					}
				},
			}
			loop.state = state.New(loop, settings.VPN{Type: vpn.Wireguard})

			if testCase.initialStatus == constants.Running {
				go func() {
					<-stopCh
					stoppedCh <- struct{}{}
					if testCase.handleLoopStart {
						<-startCh
						runningCh <- constants.Running
					}
				}()
			}

			restartDone := make(chan struct{})
			go func() {
				defer close(restartDone)
				loop.restartVPN(t.Context(), errors.New("boom"))
			}()

			if testCase.expectTimer {
				backoffDuration := <-timerArmed
				assert.Equal(t, initialBackoff, backoffDuration)
				testCase.duringBackoff(t, loop, timerCh)
			}

			<-restartDone
			if !testCase.expectTimer {
				assert.Equal(t, int32(0), timerCalls.Load())
			}
			assert.Equal(t, testCase.expectTimerStop, timerStopped.Load())
			assert.Equal(t, testCase.expectedStatus, loop.GetStatus())
		})
	}
}

func Test_Loop_onTunnelUp(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct{}{
		"canceled_while_waiting_for_health_done": {},
	}

	for name := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			healthChecker := &stubHealthChecker{}
			healthServer := &stubHealthServer{}
			onInternetCalled := make(chan struct{})
			loop := &Loop{
				healthSettings: settings.Health{
					RestartVPN:   new(true),
					StartupDelay: new(time.Duration(0)),
				},
				healthChecker: healthChecker,
				healthServer:  healthServer,
				dnsLooper:     &stubDNSLoop{onInternetCalled: onInternetCalled},
				logger:        log.New(log.SetWriters(io.Discard)),
				client:        &http.Client{Timeout: time.Second},
				healthDone:    make(chan struct{}), // intentionally open so claimHealthDone blocks
			}
			loop.state = state.New(loop, settings.VPN{Type: vpn.OpenVPN})

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			finished := make(chan struct{})
			go func() {
				defer close(finished)
				loop.onTunnelUp(ctx, t.Context(), tunnelUpData{vpnIntf: "tun0"})
			}()

			<-onInternetCalled
			cancel()
			<-finished

			assert.Equal(t, int32(0), healthChecker.setConfigCalls.Load())
			assert.Equal(t, int32(0), healthChecker.startCalls.Load())
			assert.Equal(t, int32(0), healthServer.setErrorCalls.Load())
		})
	}
}
