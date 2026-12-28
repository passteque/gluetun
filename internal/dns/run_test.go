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
		iterations       uint
		makeLogger       func(ctrl *gomock.Controller, iterations uint) Logger
		makeLoop         func(t *testing.T, logger Logger) *Loop
		interactWithLoop func(t *testing.T, loop *Loop)
	}{
		"plain_dns_apply_status_running_repeatedly": {
			iterations: 200,
			makeLogger: func(ctrl *gomock.Controller, iterations uint) Logger {
				plainAddresses := []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Infof("ready and using plain DNS resolvers: %v", plainAddresses).
					Times(int(iterations))
				return logger
			},
			makeLoop: func(t *testing.T, logger Logger) *Loop {
				t.Helper()

				start := make(chan struct{})
				running := make(chan models.LoopStatus)
				stop := make(chan struct{})
				stopped := make(chan struct{})
				statusManager := loopstate.New(constants.Stopped, start, running, stop, stopped)
				dnsSettings := settings.DNS{
					ServerEnabled:          new(false),
					UpstreamPlainAddresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")},
				}
				updateTicker := (chan<- struct{})(nil)
				return &Loop{
					statusManager:  statusManager,
					state:          state.New(statusManager, dnsSettings, updateTicker),
					resolvConf:     filepath.Join(t.TempDir(), "resolv.conf"),
					logger:         logger,
					userTrigger:    true,
					start:          start,
					running:        running,
					stop:           stop,
					stopped:        stopped,
					setInternalDNS: func(nameserver.SettingsInternalDNS) {},
				}
			},
			interactWithLoop: func(t *testing.T, loop *Loop) {
				t.Helper()

				outcome, err := loop.ApplyStatus(t.Context(), constants.Running)
				require.NoError(t, err)
				require.Equal(t, "running", outcome)
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			logger := testCase.makeLogger(ctrl, testCase.iterations)

			for range testCase.iterations {
				loop := testCase.makeLoop(t, logger)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go loop.Run(ctx, done)

				testCase.interactWithLoop(t, loop)

				cancel()
				<-done
			}
		})
	}
}
