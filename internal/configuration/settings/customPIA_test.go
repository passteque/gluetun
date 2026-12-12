package settings

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

type serversStub struct {
	servers []models.Server
}

func (s serversStub) FilterServers(string, ServerSelection) ([]models.Server, error) {
	return s.servers, nil
}

func (s serversStub) GetFilterChoices(string) (choices models.FilterChoices) {
	for _, server := range s.servers {
		choices.Hostnames = append(choices.Hostnames, server.Hostname)
	}
	return choices
}

type warnCounter struct{ count *int }

func (w warnCounter) Warn(string) { *w.count++ }

func testPIAServers() serversStub {
	return serversStub{servers: []models.Server{
		{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		{ServerName: "shared", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
	}}
}

func Test_Provider_setCustomPIAServer(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		endpointIP string
		names      []string
		hostnames  []string
		wantName   string
		wantHost   string
		errMessage string
	}{
		"found_by_ip": {
			endpointIP: "192.0.2.2", names: []string{"shared"},
			wantName: "shared", wantHost: "second.pvt.site",
		},
		"name_found_by_ip": {
			endpointIP: "192.0.2.2",
			wantName:   "shared", wantHost: "second.pvt.site",
		},
		"found_by_name": {
			endpointIP: "192.0.2.9", names: []string{"shared"},
			wantName: "shared", wantHost: "first.pvt.site",
		},
		"set_by_user": {
			endpointIP: "192.0.2.2", names: []string{"mine"}, hostnames: []string{"mine.pvt.site"},
			wantName: "mine", wantHost: "mine.pvt.site",
		},
		"no_name": {
			endpointIP: "192.0.2.9",
			errMessage: "server name is not set and cannot be found from the endpoint IP address, " +
				"set it with SERVER_NAMES",
		},
		"no_hostname": {
			endpointIP: "192.0.2.9", names: []string{"new"},
			errMessage: "no hostname found for server name new, set it with SERVER_HOSTNAMES",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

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

			err := provider.setCustomPIAServer(testPIAServers())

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
		accepted bool
		warnings int
	}{
		"in_data":                  {name: "shared", hostname: "First.pvt.site", accepted: true},
		"unknown_for_known_server": {name: "shared", hostname: "typo.pvt.site"},
		"outdated_data":            {name: "new", hostname: "new.pvt.site", accepted: true, warnings: 1},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			warnings := 0
			selection := ServerSelection{
				VPN:       vpn.OpenVPN,
				Names:     []string{testCase.name},
				Hostnames: []string{testCase.hostname},
			}

			choices := customHostnameChoices(selection, testPIAServers(), warnCounter{count: &warnings})

			err := atLeastOneIsOneOfCaseInsensitive(selection.Hostnames, choices, warnCounter{count: new(int)})
			assert.Equal(t, testCase.accepted, err == nil)
			assert.Equal(t, testCase.warnings, warnings)
		})
	}
}
