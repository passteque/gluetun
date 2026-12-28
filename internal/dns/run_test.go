package dns

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/qdm12/dns/v2/pkg/nameserver"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/dns/state"
	"github.com/qdm12/gluetun/internal/loopstate"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Loop_Run(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		iterations  int
		dnsSettings func() settings.DNS
		makeLogger  func(ctrl *gomock.Controller, iterations int) Logger
	}{
		"plain_dns_apply_status_running_repeatedly": {
			iterations: 200,
			dnsSettings: func() settings.DNS {
				return settings.DNS{
					ServerEnabled:          new(false),
					UpstreamPlainAddresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")},
				}
			},
			makeLogger: func(ctrl *gomock.Controller, iterations int) Logger {
				plainAddresses := []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Infof("ready and using plain DNS resolvers: %v", plainAddresses).
					Times(iterations)
				return logger
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			logger := testCase.makeLogger(ctrl, testCase.iterations)
			dnsSettings := testCase.dnsSettings()
			resolvConf := filepath.Join(t.TempDir(), "resolv.conf")

			for range testCase.iterations {
				start := make(chan struct{})
				running := make(chan models.LoopStatus)
				stop := make(chan struct{})
				stopped := make(chan struct{})
				updateTicker := make(chan struct{})

				statusManager := loopstate.New(constants.Stopped, start, running, stop, stopped)
				loop := &Loop{
					statusManager:  statusManager,
					state:          state.New(statusManager, dnsSettings, updateTicker),
					resolvConf:     resolvConf,
					logger:         logger,
					userTrigger:    true,
					start:          start,
					running:        running,
					stop:           stop,
					stopped:        stopped,
					updateTicker:   updateTicker,
					setInternalDNS: func(nameserver.SettingsInternalDNS) {},
				}

				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go loop.Run(ctx, done)

				outcome, err := loop.ApplyStatus(ctx, constants.Running)
				require.NoError(t, err)
				require.Equal(t, "running", outcome)

				cancel()
				<-done
			}
		})
	}
}
