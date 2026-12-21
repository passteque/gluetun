package main

import (
	"context"
	"errors"
	"testing"

	"github.com/qdm12/goservices"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_waitAndShutdown(t *testing.T) {
	t.Parallel()

	errCrash := errors.New("boom")
	errStop := errors.New("stop failed")
	errShutdown := errors.New("shutdown failed")

	testCases := map[string]struct {
		cancelCtx       bool
		crashChannel    string
		stopperErr      error
		shutdownErr     error
		expectedErrIs   error
		expectedErrPart string
	}{
		"context_canceled_clean_shutdown": {
			cancelCtx: true,
		},
		"context_canceled_shutdown_error": {
			cancelCtx:     true,
			shutdownErr:   errShutdown,
			expectedErrIs: errShutdown,
		},
		"port_forward_crash_returns_error": {
			crashChannel:    "portForward",
			expectedErrIs:   errCrash,
			expectedErrPart: "port forwarding loop crashed: boom",
		},
		"public_ip_crash_returns_error": {
			crashChannel:    "publicIP",
			expectedErrIs:   errCrash,
			expectedErrPart: "public IP loop crashed: boom",
		},
		"socks5_crash_returns_error": {
			crashChannel:    "socks5",
			expectedErrIs:   errCrash,
			expectedErrPart: "SOCKS5 server loop crashed: boom",
		},
		"metrics_crash_returns_error": {
			crashChannel:    "metrics",
			expectedErrIs:   errCrash,
			expectedErrPart: "metrics server crashed: boom",
		},
		"crash_logs_stopper_and_shutdown_errors": {
			crashChannel:    "portForward",
			stopperErr:      errStop,
			shutdownErr:     errShutdown,
			expectedErrIs:   errCrash,
			expectedErrPart: "port forwarding loop crashed: boom",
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

			var logger log.LoggerInterface
			if testCase.stopperErr != nil || (testCase.crashChannel != "" && testCase.shutdownErr != nil) {
				mockLogger := NewMockLoggerInterface(ctrl)
				if testCase.stopperErr != nil {
					firstStopper.EXPECT().String().Return("first service")
					mockLogger.EXPECT().Error("stopping first service: stop failed")
				}
				if testCase.crashChannel != "" && testCase.shutdownErr != nil {
					mockLogger.EXPECT().Warn("shutting down: shutdown failed")
				}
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
			assert.ErrorIs(t, err, testCase.expectedErrIs)
			if testCase.expectedErrPart != "" {
				assert.ErrorContains(t, err, testCase.expectedErrPart)
			}
		})
	}
}
