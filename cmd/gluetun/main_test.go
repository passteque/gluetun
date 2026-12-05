package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubStopper struct {
	name    string
	stopErr error
	stopped bool
}

func (s *stubStopper) String() string { return s.name }

func (s *stubStopper) Stop() error {
	s.stopped = true
	return s.stopErr
}

type recordingErrorLogger struct {
	messages []string
}

func (l *recordingErrorLogger) Error(message string) {
	l.messages = append(l.messages, message)
}

func Test_waitAndShutdown(t *testing.T) {
	t.Parallel()

	errCrash := errors.New("boom")
	errStop := errors.New("stop failed")
	errShutdown := errors.New("shutdown failed")

	testCases := map[string]struct {
		cancelCtx        bool
		crashChannel     string
		stopperErr       error
		shutdownErr      error
		expectedErrIs    []error
		expectedErrParts []string
		expectedLogs     []string
	}{
		"context_canceled_clean_shutdown": {
			cancelCtx: true,
		},
		"context_canceled_shutdown_error": {
			cancelCtx:     true,
			shutdownErr:   errShutdown,
			expectedErrIs: []error{errShutdown},
		},
		"port_forward_crash_returns_error": {
			crashChannel:     "portForward",
			expectedErrIs:    []error{errCrash},
			expectedErrParts: []string{"port forwarding loop crashed: boom"},
		},
		"public_ip_crash_returns_error": {
			crashChannel:     "publicIP",
			expectedErrIs:    []error{errCrash},
			expectedErrParts: []string{"public IP loop crashed: boom"},
		},
		"socks5_crash_returns_error": {
			crashChannel:     "socks5",
			expectedErrIs:    []error{errCrash},
			expectedErrParts: []string{"SOCKS5 server loop crashed: boom"},
		},
		"metrics_crash_returns_error": {
			crashChannel:     "metrics",
			expectedErrIs:    []error{errCrash},
			expectedErrParts: []string{"metrics server crashed: boom"},
		},
		"crash_logs_stopper_error_and_joins_shutdown_error": {
			crashChannel:     "portForward",
			stopperErr:       errStop,
			shutdownErr:      errShutdown,
			expectedErrIs:    []error{errCrash, errShutdown},
			expectedErrParts: []string{"port forwarding loop crashed: boom", "shutting down: shutdown failed"},
			expectedLogs:     []string{"stopping first service: stop failed"},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			var portForwardCh, publicIPCh, socks5Ch, metricsCh chan error
			switch testCase.crashChannel {
			case "portForward":
				portForwardCh = make(chan error, 1)
				portForwardCh <- errCrash
			case "publicIP":
				publicIPCh = make(chan error, 1)
				publicIPCh <- errCrash
			case "socks5":
				socks5Ch = make(chan error, 1)
				socks5Ch <- errCrash
			case "metrics":
				metricsCh = make(chan error, 1)
				metricsCh <- errCrash
			}
			if testCase.cancelCtx {
				cancel()
			}

			firstStopper := &stubStopper{name: "first service", stopErr: testCase.stopperErr}
			secondStopper := &stubStopper{name: "second service"}
			stoppers := []serviceStopper{firstStopper, secondStopper}

			shutdownCalled := false
			shutdown := func(_ context.Context) error {
				shutdownCalled = true
				return testCase.shutdownErr
			}

			logger := &recordingErrorLogger{}

			err := waitAndShutdown(ctx, portForwardCh, publicIPCh, socks5Ch, metricsCh,
				stoppers, shutdown, logger)

			assert.True(t, firstStopper.stopped)
			assert.True(t, secondStopper.stopped)
			assert.True(t, shutdownCalled)
			assert.Equal(t, testCase.expectedLogs, logger.messages)

			if len(testCase.expectedErrIs) == 0 {
				require.NoError(t, err)
				return
			}

			for _, targetErr := range testCase.expectedErrIs {
				assert.ErrorIs(t, err, targetErr)
			}
			for _, part := range testCase.expectedErrParts {
				assert.ErrorContains(t, err, part)
			}
		})
	}
}
