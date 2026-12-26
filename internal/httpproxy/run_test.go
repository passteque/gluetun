package httpproxy

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Loop_Run(t *testing.T) {
	t.Parallel()

	t.Run("running_on_apply_status_then_stops_on_cancel", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		logger.EXPECT().Info(regexMatcher{listeningPattern})

		proxySettings := settings.HTTPProxy{
			User:              new(""),
			Password:          new(""),
			ListeningAddress:  "127.0.0.1:0",
			Stealth:           new(false),
			Log:               new(false),
			ReadHeaderTimeout: time.Second,
			ReadTimeout:       new(time.Duration(0)),
		}
		loop := NewLoop(logger, proxySettings)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go loop.Run(ctx, done)

		outcome, err := loop.ApplyStatus(ctx, constants.Running)
		require.NoError(t, err)
		require.Equal(t, "running", outcome)

		address := loop.GetAddress()
		assert.Regexp(t, `^127\.0\.0\.1:[1-9][0-9]{0,4}$`, address)
		cancel()
		<-done
	})

	t.Run("stopped_then_restarted", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		listeningRegex := regexMatcher{regexp.MustCompile(`^listening on 127\.0\.0\.1:[1-9][0-9]{0,4}$`)}
		gomock.InOrder(
			logger.EXPECT().Info(listeningRegex),
			logger.EXPECT().Info("stopping"),
			logger.EXPECT().Info("starting"),
			logger.EXPECT().Info(listeningRegex),
		)

		proxySettings := settings.HTTPProxy{
			User:              new(""),
			Password:          new(""),
			ListeningAddress:  "127.0.0.1:0",
			Stealth:           new(false),
			Log:               new(false),
			ReadHeaderTimeout: time.Second,
			ReadTimeout:       new(time.Duration(0)),
		}
		loop := NewLoop(logger, proxySettings)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go loop.Run(ctx, done)

		outcome, err := loop.ApplyStatus(ctx, constants.Running)
		require.NoError(t, err)
		require.Equal(t, "running", outcome)
		address := loop.GetAddress()
		require.Regexp(t, `^127\.0\.0\.1:[1-9][0-9]{0,4}$`, address)

		outcome, err = loop.ApplyStatus(ctx, constants.Stopped)
		require.NoError(t, err)
		require.Equal(t, "stopped", outcome)

		outcome, err = loop.ApplyStatus(ctx, constants.Running)
		require.NoError(t, err)
		require.Equal(t, "running", outcome)
		address = loop.GetAddress()
		require.Regexp(t, `^127\.0\.0\.1:[1-9][0-9]{0,4}$`, address)

		cancel()
		<-done
	})

	t.Run("cancel_while_running_repeatedly", func(t *testing.T) {
		t.Parallel()

		// The server sends a nil error when it stops because the run
		// context was canceled, which races with the loop selecting on
		// the context being done. Each iteration below has a chance of
		// selecting the nil error instead, which must not be logged.
		const iterations = 1000

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		logger.EXPECT().Info(regexMatcher{regexp.MustCompile(`^listening on 127\.0\.0\.1:[1-9][0-9]{0,4}$`)}).
			Times(iterations)

		proxySettings := settings.HTTPProxy{
			User:              new(""),
			Password:          new(""),
			ListeningAddress:  "127.0.0.1:0",
			Stealth:           new(false),
			Log:               new(false),
			ReadHeaderTimeout: time.Second,
			ReadTimeout:       new(time.Duration(0)),
		}

		for range iterations {
			loop := NewLoop(logger, proxySettings)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go loop.Run(ctx, done)

			outcome, err := loop.ApplyStatus(ctx, constants.Running)
			require.NoError(t, err)
			require.Equal(t, "running", outcome)
			loop.GetAddress()

			cancel()
			<-done
		}
	})
}
