package updater

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

func Test_keyToServer_add(t *testing.T) {
	t.Parallel()
	testCases := map[string]struct {
		initialKTS     keyToServer
		region         string
		name           string
		hostname       string
		protocol       string
		portForward    bool
		ip             netip.Addr
		expectedChange bool
		expectedKTS    keyToServer
	}{
		"add_new_server": {
			initialKTS:     keyToServer{},
			region:         "Ecuador",
			name:           "Server-12734-0a",
			hostname:       "ecuador.pvt.site",
			protocol:       constants.TCP,
			portForward:    true,
			ip:             netip.MustParseAddr("1.2.3.4"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.TCP}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  "Server-12734-0a",
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					TCP:         true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
		},
		"append_ip_to_existing_server": {
			initialKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.TCP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
			region:         "Ecuador",
			name:           "Server-12734-0a",
			hostname:       "ecuador.pvt.site",
			protocol:       constants.TCP,
			ip:             netip.MustParseAddr("5.6.7.8"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.TCP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					IPs: []netip.Addr{
						netip.MustParseAddr("1.2.3.4"),
						netip.MustParseAddr("5.6.7.8"),
					},
				},
			},
		},
		"keep_tcp_and_udp_records_of_the_same_server_separate": {
			initialKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
			region:         "Ecuador",
			name:           "Server-12734-0a",
			hostname:       "ecuador.pvt.site",
			protocol:       constants.TCP,
			ip:             netip.MustParseAddr("5.6.7.8"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.TCP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("5.6.7.8")},
				},
			},
		},
		"keep_same_ip_of_tcp_and_udp_records_in_distinct_servers": {
			initialKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
			region:         "Ecuador",
			name:           "Server-12734-0a",
			hostname:       "ecuador.pvt.site",
			protocol:       constants.TCP,
			ip:             netip.MustParseAddr("1.2.3.4"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.TCP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
		},
		"same_name_in_distinct_regions_are_distinct_servers": {
			initialKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
			region:         "Peru",
			name:           "Server-12734-0a",
			hostname:       "peru.pvt.site",
			protocol:       constants.UDP,
			portForward:    true,
			ip:             netip.MustParseAddr("9.10.11.12"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{region: "Peru", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  "Server-12734-0a",
					Hostname:    "peru.pvt.site",
					Region:      "Peru",
					UDP:         true,
					PortForward: true,
					IPs:         []netip.Addr{netip.MustParseAddr("9.10.11.12")},
				},
			},
		},
		"existing_server_with_same_ip_is_not_changed": {
			initialKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
			region:   "Ecuador",
			name:     "Server-12734-0a",
			hostname: "ecuador.pvt.site",
			protocol: constants.UDP,
			ip:       netip.MustParseAddr("1.2.3.4"),
			expectedKTS: keyToServer{
				serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			change := testCase.initialKTS.add(testCase.region, testCase.name, testCase.hostname,
				testCase.protocol, testCase.portForward, testCase.ip)

			assert.Equal(t, testCase.expectedChange, change)
			assert.Equal(t, testCase.expectedKTS, testCase.initialKTS)
		})
	}
}

func Test_keyToServer_toServersSlice(t *testing.T) {
	t.Parallel()

	kts := keyToServer{
		serverKey{region: "Ecuador", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
			VPN:      vpn.OpenVPN,
			Hostname: "ecuador.pvt.site",
			Region:   "Ecuador",
		},
		serverKey{region: "Peru", name: "Server-12734-0a", protocol: constants.UDP}: models.Server{
			VPN:      vpn.OpenVPN,
			Hostname: "peru.pvt.site",
			Region:   "Peru",
		},
	}

	servers := kts.toServersSlice()

	assert.ElementsMatch(t, []models.Server{
		{VPN: vpn.OpenVPN, Hostname: "ecuador.pvt.site", Region: "Ecuador"},
		{VPN: vpn.OpenVPN, Hostname: "peru.pvt.site", Region: "Peru"},
	}, servers)
}
