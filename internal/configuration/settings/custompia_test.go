package settings

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Provider_setCustomPIAServer(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		servers    []models.Server // nil if the servers data must not be read
		endpointIP string
		names      []string
		hostnames  []string
		wantName   string
		wantHost   string
		errMessage string
	}{
		"found_by_ip": {
			servers: []models.Server{
				{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
				{ServerName: "shared", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
			},
			endpointIP: "192.0.2.2",
			names:      []string{"shared"},
			wantName:   "shared",
			wantHost:   "second.pvt.site",
		},
		"name_found_by_ip": {
			servers: []models.Server{
				{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
				{ServerName: "shared", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
			},
			endpointIP: "192.0.2.2",
			wantName:   "shared",
			wantHost:   "second.pvt.site",
		},
		"found_by_name": {
			servers: []models.Server{
				{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
				{ServerName: "shared", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
			},
			endpointIP: "192.0.2.9",
			names:      []string{"shared"},
			wantName:   "shared",
			wantHost:   "first.pvt.site",
		},
		"set_by_user": {
			endpointIP: "192.0.2.2",
			names:      []string{"mine"},
			hostnames:  []string{"mine.pvt.site"},
			wantName:   "mine",
			wantHost:   "mine.pvt.site",
		},
		"no_name": {
			servers: []models.Server{
				{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
			},
			endpointIP: "192.0.2.9",
			errMessage: "server name is not set and cannot be found from the endpoint IP address, " +
				"set it with SERVER_NAMES",
		},
		"no_hostname": {
			servers: []models.Server{
				{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
			},
			endpointIP: "192.0.2.9",
			names:      []string{"new"},
			errMessage: "no hostname found for server name new, set it with SERVER_HOSTNAMES",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			filterChoicesGetter := NewMockFilterChoicesGetter(ctrl)
			if testCase.servers != nil {
				// The servers data is read once for each of UDP and TCP.
				filterChoicesGetter.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return(testCase.servers, nil).Times(2)
			}

			enabled := true
			piaProvider := providers.PrivateInternetAccess
			provider := Provider{
				Name: providers.Custom,
				ServerSelection: ServerSelection{
					VPN:       vpn.Wireguard,
					Names:     testCase.names,
					Hostnames: testCase.hostnames,
					Wireguard: WireguardSelection{EndpointIP: netip.MustParseAddr(testCase.endpointIP)},
				},
				PortForwarding: PortForwarding{Enabled: &enabled, Provider: &piaProvider},
			}

			err := provider.setCustomPIAServer(filterChoicesGetter)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, []string{testCase.wantName}, provider.ServerSelection.Names)
			assert.Equal(t, []string{testCase.wantHost}, provider.ServerSelection.Hostnames)
		})
	}
}

func Test_customHostnameChoices(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		name     string
		hostname string
		servers  []models.Server // nil if the servers data must not be read
		accepted bool
		warning  string
	}{
		"in_data": {name: "shared", hostname: "First.pvt.site", accepted: true},
		"unknown_for_known_server": {
			name: "shared", hostname: "typo.pvt.site",
			servers: []models.Server{{ServerName: "shared", Hostname: "first.pvt.site"}},
		},
		"outdated_data": {
			name: "new", hostname: "new.pvt.site", accepted: true,
			servers: []models.Server{{ServerName: "shared", Hostname: "first.pvt.site"}},
			warning: "hostname new.pvt.site and this server are not in the Private Internet Access " +
				"servers data, which is probably outdated: using the hostname anyway",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			filterChoicesGetter := NewMockFilterChoicesGetter(ctrl)
			filterChoicesGetter.EXPECT().GetFilterChoices(providers.PrivateInternetAccess).
				Return(models.FilterChoices{Hostnames: []string{"first.pvt.site", "second.pvt.site"}})
			if testCase.servers != nil {
				// The servers data is read once for each of UDP and TCP.
				filterChoicesGetter.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return(testCase.servers, nil).Times(2)
			}
			warner := NewMockWarner(ctrl)
			if testCase.warning != "" {
				warner.EXPECT().Warn(testCase.warning)
			}

			selection := ServerSelection{
				VPN:       vpn.OpenVPN,
				Names:     []string{testCase.name},
				Hostnames: []string{testCase.hostname},
			}

			choices := customHostnameChoices(selection, filterChoicesGetter, warner)

			accepted := slices.ContainsFunc(choices, func(choice string) bool {
				return strings.EqualFold(choice, testCase.hostname)
			})
			assert.Equal(t, testCase.accepted, accepted)
		})
	}
}
