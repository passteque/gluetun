package httpproxy

import (
	"context"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Loop_Run(t *testing.T) {
	t.Parallel()

	t.Run("enabled_at_start_stops_on_cancel", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		logger.EXPECT().Info(gomock.Regex(`^listening on 127\.0\.0\.1:[1-9][0-9]{0,4}$`))

		proxySettings := settings.HTTPProxy{
			ListeningAddress: "127.0.0.1:0",
			Enabled:          new(true),
		}
		proxySettings.SetDefaults()
		loop := NewLoop(logger, proxySettings)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go loop.Run(ctx, done)

		address := loop.GetAddress()
		assert.Regexp(t, `^127\.0\.0\.1:[1-9][0-9]{0,4}$`, address)
		cancel()
		<-done
	})
}
