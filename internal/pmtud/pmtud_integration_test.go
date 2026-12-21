//go:build integration

package pmtud

import (
	"net/netip"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/firewall/firewalltest"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/require"
)

func Test_PathMTUDiscover(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutRawNetworking(t)

	const physicalLinkMTU = 1500
	const timeout = time.Second

	logger := log.New(log.SetLevel(log.LevelDebug))

	fw := firewalltest.New(t)

	icmpAddrs := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
	}
	tcpAddrs := []netip.AddrPort{
		netip.MustParseAddrPort("1.1.1.1:80"),
	}
	mtu, err := PathMTUDiscover(t.Context(), icmpAddrs, tcpAddrs,
		physicalLinkMTU, timeout, fw, logger)
	require.NoError(t, err)
	t.Log("MTU found:", mtu)
}
