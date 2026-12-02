package updater

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_addData_wireguard(t *testing.T) {
	t.Parallel()

	region := regionData{
		Name:        "CA Vancouver",
		DNS:         "ca-vancouver.privacy.network",
		PortForward: true,
	}
	region.Servers.UDP = []serverData{{
		IP: netip.MustParseAddr("198.51.100.1"),
		CN: "vancouver-openvpn",
	}}
	region.Servers.WG = []serverData{{
		IP: netip.MustParseAddr("198.51.100.2"),
		CN: "vancouver439",
	}}
	serversByKey := make(keyToServer)

	changed := addData([]regionData{region}, serversByKey)
	require.True(t, changed)
	servers := serversByKey.toServersSlice()
	require.Len(t, servers, 2)

	serverByVPN := make(map[string]models.Server, len(servers))
	for _, server := range servers {
		serverByVPN[server.VPN] = server
	}
	wireguardServer := serverByVPN[vpn.Wireguard]
	assert.Equal(t, "vancouver439", wireguardServer.ServerName)
	assert.Equal(t, region.Name, wireguardServer.Region)
	assert.Equal(t, region.DNS, wireguardServer.Hostname)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.2")}, wireguardServer.IPs)
	assert.True(t, wireguardServer.PortForward)
	assert.True(t, wireguardServer.WireguardDynamic)
	assert.False(t, wireguardServer.TCP)
	assert.False(t, wireguardServer.UDP)
}

func Test_addData(t *testing.T) {
	t.Parallel()

	const cn = "Server-12734-0a"

	testCases := map[string]struct {
		// regions is added as many times as there are expected changes.
		regions         []regionData
		expectedChanges []bool
		expectedKTS     keyToServer
	}{
		"merges_tcp_and_udp_records_of_the_same_server": {
			regions: []regionData{testRegion("Ecuador", "ecuador.pvt.site", true,
				[]serverData{{IP: netip.MustParseAddr("1.2.3.4"), CN: cn}},
				[]serverData{{IP: netip.MustParseAddr("5.6.7.8"), CN: cn}},
			)},
			expectedChanges: []bool{true, false},
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: cn}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					TCP:         true,
					UDP:         true,
					IPs: []netip.Addr{
						netip.MustParseAddr("1.2.3.4"),
						netip.MustParseAddr("5.6.7.8"),
					},
				},
			},
		},
		"keeps_distinct_regions_sharing_a_server_name_separate": {
			regions: []regionData{
				testRegion("Ecuador", "ecuador.pvt.site", true,
					[]serverData{{IP: netip.MustParseAddr("1.2.3.4"), CN: cn}}, nil),
				testRegion("Peru", "peru.pvt.site", false,
					[]serverData{{IP: netip.MustParseAddr("9.10.11.12"), CN: cn}}, nil),
			},
			expectedChanges: []bool{true, false},
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: cn}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					UDP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{vpn: vpn.OpenVPN, region: "Peru", name: cn}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: cn,
					Hostname:   "peru.pvt.site",
					Region:     "Peru",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("9.10.11.12")},
				},
			},
		},
		"keeps_distinct_servers_of_the_same_region_separate": {
			regions: []regionData{testRegion("Ecuador", "ecuador.pvt.site", true,
				[]serverData{
					{IP: netip.MustParseAddr("1.2.3.4"), CN: cn},
					{IP: netip.MustParseAddr("5.6.7.8"), CN: "Server-12735-1a"},
				}, nil,
			)},
			expectedChanges: []bool{true, false},
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: cn}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					UDP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12735-1a"}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  "Server-12735-1a",
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					UDP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("5.6.7.8")},
				},
			},
		},
		"skips_offline_regions": {
			regions: []regionData{{
				Name:    "Algeria",
				DNS:     "algeria.pvt.site",
				Offline: true,
			}},
			expectedChanges: []bool{false},
			expectedKTS:     keyToServer{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			kts := make(keyToServer)

			for _, expectedChange := range testCase.expectedChanges {
				change := addData(testCase.regions, kts)
				assert.Equal(t, expectedChange, change)
			}

			assert.Equal(t, testCase.expectedKTS, kts)
		})
	}
}

func testRegion(name, dns string, portForward bool, udp, tcp []serverData) (region regionData) {
	region.Name = name
	region.DNS = dns
	region.PortForward = portForward
	region.Servers.UDP = udp
	region.Servers.TCP = tcp
	return region
}
