package main

import (
	"context"
	"errors"
	"testing"

	"github.com/qdm12/goservices"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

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
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			var portForwardCh, publicIPCh, socks5Ch, metricsCh chan error
			if testCase.crashChannel != "" {
				crashCh := make(chan error, 1)
				crashCh <- errCrash
				switch testCase.crashChannel {
				case "portForward":
					portForwardCh = crashCh
				case "publicIP":
					publicIPCh = crashCh
				case "socks5":
					socks5Ch = crashCh
				case "metrics":
					metricsCh = crashCh
				}
			}
			if testCase.cancelCtx {
				cancel()
			}

			firstStopper := NewMockStopper(ctrl)
			firstStopper.EXPECT().Stop().Return(testCase.stopperErr)

			secondStopper := NewMockStopper(ctrl)
			secondStopper.EXPECT().Stop().Return(nil)

			var logger errorLogger
			if testCase.stopperErr != nil {
				firstStopper.EXPECT().String().Return("first service")
				mockLogger := NewMockerrorLogger(ctrl)
				mockLogger.EXPECT().Error("stopping first service: stop failed")
				logger = mockLogger
			}

			stoppers := []goservices.Stopper{firstStopper, secondStopper}

			shutdownCalled := false
			shutdown := func(_ context.Context) error {
				shutdownCalled = true
				return testCase.shutdownErr
			}

			err := waitAndShutdown(ctx, portForwardCh, publicIPCh, socks5Ch, metricsCh,
				stoppers, shutdown, logger)

			assert.True(t, shutdownCalled)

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
