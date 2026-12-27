package dns

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Test_Loop_Run does not run in parallel because usePlainServers mutates
// [net.DefaultResolver].
func Test_Loop_Run(t *testing.T) {
	originalPreferGo := net.DefaultResolver.PreferGo
	originalDial := net.DefaultResolver.Dial
	t.Cleanup(func() {
		net.DefaultResolver.PreferGo = originalPreferGo
		net.DefaultResolver.Dial = originalDial
	})

	t.Run("plain_dns_apply_status_running_repeatedly", func(t *testing.T) {
		const iterations = 200
		plainAddresses := []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked").
			Times(iterations)
		logger.EXPECT().Infof("ready and using plain DNS resolvers: %v", plainAddresses).
			Times(iterations)

		dnsSettings := settings.DNS{
			ServerEnabled:          new(false),
			UpstreamPlainAddresses: plainAddresses,
		}
		resolvConf := filepath.Join(t.TempDir(), "resolv.conf")

		for range iterations {
			loop, err := NewLoop(dnsSettings, nil, logger, nil, nil)
			require.NoError(t, err)
			loop.resolvConf = resolvConf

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
