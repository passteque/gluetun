//go:build integration

package privateinternetaccess

import (
	"io"
	"testing"
	"time"

	dnsprovider "github.com/qdm12/dns/v2/pkg/provider"
	"github.com/qdm12/gluetun/internal/command"
	"github.com/qdm12/gluetun/internal/firewall"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/restrictednet"
	"github.com/qdm12/gluetun/internal/routing"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Test_Provider_apiConnectionDefaults_live makes a real request to the private
// internet access API, over a real restricted network route, and verifies the
// built-in default ports are still served by the API.
//
// This test exists because users who do not allow API access without the VPN
// tunnel use the built-in ports, and private internet access silently retires
// ports from time to time. When it fails, update the built-in ports defined by
// connectionDefaults.
func Test_Provider_apiConnectionDefaults_live(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	if deadline, ok := t.Deadline(); ok {
		const minTimeout = 3 * time.Second
		require.GreaterOrEqual(t, time.Until(deadline), minTimeout,
			"not enough time remaining for the API request, need at least %s", minTimeout)
	}

	ctx := t.Context()

	logger := log.New(log.SetWriters(io.Discard))
	netLinker := netlink.New(logger.New(log.SetComponent("netlink")))
	routingConf := routing.New(netLinker, logger.New(log.SetComponent("routing")))

	defaultRoutes, err := routingConf.DefaultRoutes()
	require.NoError(t, err)
	require.NotEmpty(t, defaultRoutes)

	localNetworks, err := routingConf.LocalNetworks()
	require.NoError(t, err)

	cmder := command.New()
	firewallConf, err := firewall.NewConfig(ctx,
		logger.New(log.SetComponent("firewall")),
		logger.New(log.SetComponent("iptables")),
		cmder, netLinker, defaultRoutes, localNetworks)
	require.NoError(t, err)

	restrictedNetClient := restrictednet.New(restrictednet.Settings{
		DefaultInterface:  defaultRoutes[0].NetInterface,
		IPv6Supported:     new(false),
		Firewall:          firewallConf,
		UpstreamResolvers: []dnsprovider.Provider{dnsprovider.Cloudflare(), dnsprovider.Google()},
	})

	ctrl := gomock.NewController(t)
	warner := NewMockWarner(ctrl)

	provider := &Provider{
		restrictedNetClient: restrictedNetClient,
		timeNow:             time.Now,
		warner:              warner,
	}

	preferred := connectionDefaults()
	defaults, err := provider.apiConnectionDefaults(ctx, preferred)
	require.NoError(t, err)

	assert.Equal(t, preferred.OpenVPNTCPPort, defaults.OpenVPNTCPPort,
		"the built-in default tcp port is no longer served by the api")
	assert.Equal(t, preferred.OpenVPNUDPPort, defaults.OpenVPNUDPPort,
		"the built-in default udp port is no longer served by the api")
}
