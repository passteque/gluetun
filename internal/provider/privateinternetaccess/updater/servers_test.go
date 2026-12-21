package updater

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

func Test_addData(t *testing.T) {
	t.Parallel()

	const cn = "Server-12734-0a"

	testCases := map[string]struct {
		// regions is added as many times as there are expected changes.
		regions         []regionData
		expectedChanges []bool
		expectedKTS     keyToServer
	}{
		"keeps_tcp_and_udp_records_of_the_same_server_separate": {
			regions: []regionData{testRegion("Ecuador", "ecuador.pvt.site", true,
				[]serverData{{IP: netip.MustParseAddr("1.2.3.4"), CN: cn}},
				[]serverData{{IP: netip.MustParseAddr("5.6.7.8"), CN: cn}},
			)},
			expectedChanges: []bool{true, false},
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: cn, protocol: constants.UDP}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					UDP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Ecuador", name: cn, protocol: constants.TCP}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					TCP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("5.6.7.8")},
				},
			},
		},
		"keeps_same_ip_of_tcp_and_udp_records_separate": {
			regions: []regionData{testRegion("Ecuador", "ecuador.pvt.site", false,
				[]serverData{{IP: netip.MustParseAddr("1.2.3.4"), CN: cn}},
				[]serverData{{IP: netip.MustParseAddr("1.2.3.4"), CN: cn}},
			)},
			expectedChanges: []bool{true, false},
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: cn, protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: cn,
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Ecuador", name: cn, protocol: constants.TCP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: cn,
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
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
				serverKey{region: "Ecuador", name: cn, protocol: constants.UDP}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					UDP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Peru", name: cn, protocol: constants.UDP}: models.Server{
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
				serverKey{region: "Ecuador", name: cn, protocol: constants.UDP}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  cn,
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					UDP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Ecuador", name: "Server-12735-1a", protocol: constants.UDP}: models.Server{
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
