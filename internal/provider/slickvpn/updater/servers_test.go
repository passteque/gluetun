package updater

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/updater/resolver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Updater_FetchServers(t *testing.T) {
	t.Parallel()

	addrAMS := netip.MustParseAddr("151.236.14.57")
	addrBOS := netip.MustParseAddr("192.34.83.144")
	addrCMH := netip.MustParseAddr("207.182.134.3")
	addrHOU := netip.MustParseAddr("162.218.229.130")
	addrLAX := netip.MustParseAddr("104.247.220.10")
	addrLGA := netip.MustParseAddr("206.221.178.210")
	addrMAN := netip.MustParseAddr("91.109.246.6")
	addrMCI := netip.MustParseAddr("192.187.101.186")
	addrSIN := netip.MustParseAddr("139.162.55.80")
	addrSLC := netip.MustParseAddr("209.95.48.179")
	addrSTL := netip.MustParseAddr("209.135.132.136")

	// Sorted as models.SortableServers does: by country, then region, then city.
	allServers := []models.Server{
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw2.ams3.slickvpn.com", Region: "Europe", Country: "Netherlands", City: "Amsterdam",
			IPs: []netip.Addr{addrAMS},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw2.sin2.slickvpn.com", Region: "Asia", Country: "Singapore", City: "Singapore",
			IPs: []netip.Addr{addrSIN},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.man2.slickvpn.com", Region: "Europe", Country: "United Kingdom", City: "Manchester",
			IPs: []netip.Addr{addrMAN},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.bos1.slickvpn.com", Region: "North America", Country: "United States", City: "Boston",
			IPs: []netip.Addr{addrBOS},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.cmh1.slickvpn.com", Region: "North America", Country: "United States", City: "Columbus",
			IPs: []netip.Addr{addrCMH},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw2.hou1.slickvpn.com", Region: "North America", Country: "United States", City: "Houston",
			IPs: []netip.Addr{addrHOU},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.mci2.slickvpn.com", Region: "North America", Country: "United States", City: "Kansas City",
			IPs: []netip.Addr{addrMCI},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.lax2.slickvpn.com", Region: "North America", Country: "United States", City: "Los Angeles",
			IPs: []netip.Addr{addrLAX},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.lga2.slickvpn.com", Region: "North America", Country: "United States", City: "New York",
			IPs: []netip.Addr{addrLGA},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw2.slc1.slickvpn.com", Region: "North America", Country: "United States", City: "Salt Lake City",
			IPs: []netip.Addr{addrSLC},
		},
		{
			VPN: vpn.OpenVPN, TCP: true, UDP: true,
			Hostname: "gw1.stl1.slickvpn.com", Region: "North America", Country: "United States", City: "St Louis",
			IPs: []netip.Addr{addrSTL},
		},
	}

	allHostToIPs := make(map[string][]netip.Addr, len(allServers))
	for _, server := range allServers {
		allHostToIPs[server.Hostname] = server.IPs
	}

	// Two gateways less than the 11 hardcoded ones, which is more than the single
	// resolution failure tolerated by parallelResolverSettings.
	hostToIPsMissingTwo := maps.Clone(allHostToIPs)
	delete(hostToIPsMissingTwo, "gw2.sin2.slickvpn.com")
	delete(hostToIPsMissingTwo, "gw1.stl1.slickvpn.com")

	// One gateway less than the 11 hardcoded ones, which is the single resolution
	// failure tolerated by parallelResolverSettings.
	hostToIPsMissingOne := maps.Clone(allHostToIPs)
	delete(hostToIPsMissingOne, "gw2.sin2.slickvpn.com")
	serversMissingSin := slices.DeleteFunc(slices.Clone(allServers), func(server models.Server) bool {
		return server.Hostname == "gw2.sin2.slickvpn.com"
	})

	testCases := map[string]struct {
		minServers      int
		hostToIPs       map[string][]netip.Addr
		resolveWarnings []string
		resolveErr      error
		servers         []models.Server
		errIs           error
		errMessage      string
	}{
		"success": {
			minServers:      11,
			hostToIPs:       allHostToIPs,
			resolveWarnings: []string{"this is a warning"},
			servers:         allServers,
		},
		"min_servers_capped_to_hardcoded_servers": {
			// The stored server count is greater than the hardcoded server count since
			// SlickVPN consolidated their gateways, see gluetun-servers#15.
			minServers: 20,
			hostToIPs:  allHostToIPs,
			servers:    allServers,
		},
		"unresolved_server_dropped": {
			minServers: 1,
			hostToIPs:  hostToIPsMissingOne,
			servers:    serversMissingSin,
		},
		"not_enough_servers_resolved": {
			minServers: 10,
			hostToIPs:  hostToIPsMissingTwo,
			errIs:      common.ErrNotEnoughServers,
			errMessage: "not enough servers found: 9 and expected at least 10",
		},
		"resolve_error": {
			minServers:      1,
			hostToIPs:       allHostToIPs,
			resolveWarnings: []string{"this is a warning"},
			resolveErr:      errors.New("boom"),
			errMessage:      "resolving hosts: boom",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			settings := parallelResolverSettings([]string{
				"gw1.bos1.slickvpn.com", "gw1.cmh1.slickvpn.com", "gw1.lax2.slickvpn.com",
				"gw1.lga2.slickvpn.com", "gw1.man2.slickvpn.com", "gw1.mci2.slickvpn.com",
				"gw1.stl1.slickvpn.com", "gw2.ams3.slickvpn.com", "gw2.hou1.slickvpn.com",
				"gw2.sin2.slickvpn.com", "gw2.slc1.slickvpn.com",
			})

			parallelResolver := common.NewMockParallelResolver(ctrl)
			parallelResolver.EXPECT().Resolve(ctx, settingsMatcher{expected: settings}).
				Return(testCase.hostToIPs, testCase.resolveWarnings, testCase.resolveErr)

			warner := common.NewMockWarner(ctrl)
			for _, warning := range testCase.resolveWarnings {
				warner.EXPECT().Warn(warning)
			}

			updater := &Updater{
				parallelResolver: parallelResolver,
				warner:           warner,
			}

			servers, err := updater.FetchServers(ctx, testCase.minServers)

			if testCase.errMessage != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, testCase.errMessage)
				if testCase.errIs != nil {
					assert.ErrorIs(t, err, testCase.errIs)
				}
				assert.Nil(t, servers)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, testCase.servers, servers)
			}
		})
	}
}

// settingsMatcher matches resolver.ParallelSettings values, ignoring the order
// of the hosts to resolve.
type settingsMatcher struct {
	expected resolver.ParallelSettings
}

var _ gomock.Matcher = settingsMatcher{}

func (m settingsMatcher) Matches(x any) bool {
	settings, ok := x.(resolver.ParallelSettings)
	if !ok {
		return false
	}
	if settings.MaxFailRatio != m.expected.MaxFailRatio ||
		settings.FailEarly != m.expected.FailEarly ||
		settings.Repeat != m.expected.Repeat {
		return false
	}
	gotHosts := slices.Clone(settings.Hosts)
	wantHosts := slices.Clone(m.expected.Hosts)
	slices.Sort(gotHosts)
	slices.Sort(wantHosts)
	return slices.Equal(gotHosts, wantHosts)
}

func (m settingsMatcher) String() string {
	return fmt.Sprintf("is equal to hosts %s in any order", strings.Join(m.expected.Hosts, ", "))
}
