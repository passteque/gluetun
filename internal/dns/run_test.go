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

	const plainDNSIterations = 200

	testCases := map[string]struct {
		makeLogger       func(ctrl *gomock.Controller) Logger
		makeLoop         func(t *testing.T, logger Logger) *Loop
		interactWithLoop func(t *testing.T, loop *Loop)
	}{
		"plain_dns_apply_status_running_repeatedly": {
			makeLogger: func(ctrl *gomock.Controller) Logger {
				plainAddresses := []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}
				logger := NewMockLogger(ctrl)
				calls := make([]any, 0, plainDNSIterations*3-1)
				for i := range plainDNSIterations {
					if i > 0 {
						calls = append(calls, logger.EXPECT().Info("starting"))
					}
					calls = append(
						calls,
						logger.EXPECT().Infof("ready and using plain DNS resolvers: %v", plainAddresses),
						logger.EXPECT().Info("stopping"),
					)
				}
				gomock.InOrder(calls...)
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
					resolvPath:     filepath.Join(t.TempDir(), "resolv.conf"),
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

				for range plainDNSIterations {
					outcome, err := loop.ApplyStatus(t.Context(), constants.Running)
					require.NoError(t, err)
					require.Equal(t, "running", outcome)

					outcome, err = loop.ApplyStatus(t.Context(), constants.Stopped)
					require.NoError(t, err)
					require.Equal(t, "stopped", outcome)
				}
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			logger := testCase.makeLogger(ctrl)

			loop := testCase.makeLoop(t, logger)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go loop.Run(ctx, done)

			testCase.interactWithLoop(t, loop)

			cancel()
			<-done
		})
	}
}
