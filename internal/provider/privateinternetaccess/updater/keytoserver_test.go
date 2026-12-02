package updater

import (
	"net/netip"
	"testing"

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
		tcp            bool
		udp            bool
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
			portForward:    true,
			ip:             netip.MustParseAddr("1.2.3.4"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
					VPN:         vpn.OpenVPN,
					ServerName:  "Server-12734-0a",
					Hostname:    "ecuador.pvt.site",
					Region:      "Ecuador",
					PortForward: true,
					IPs:         []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
		},
		"merge_tcp_into_existing_udp_server": {
			initialKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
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
			tcp:            true,
			ip:             netip.MustParseAddr("5.6.7.8"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					UDP:        true,
					IPs: []netip.Addr{
						netip.MustParseAddr("1.2.3.4"),
						netip.MustParseAddr("5.6.7.8"),
					},
				},
			},
		},
		"same_name_in_distinct_regions_are_distinct_servers": {
			initialKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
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
			udp:            true,
			portForward:    true,
			ip:             netip.MustParseAddr("9.10.11.12"),
			expectedChange: true,
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
				serverKey{vpn: vpn.OpenVPN, region: "Peru", name: "Server-12734-0a"}: models.Server{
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
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
			region:   "Ecuador",
			name:     "Server-12734-0a",
			hostname: "ecuador.pvt.site",
			udp:      true,
			ip:       netip.MustParseAddr("1.2.3.4"),
			expectedKTS: keyToServer{
				serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
					VPN:        vpn.OpenVPN,
					ServerName: "Server-12734-0a",
					Hostname:   "ecuador.pvt.site",
					Region:     "Ecuador",
					TCP:        true,
					UDP:        true,
					IPs:        []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			change := testCase.initialKTS.add(vpn.OpenVPN, testCase.region, testCase.name, testCase.hostname,
				testCase.tcp, testCase.udp, testCase.portForward, testCase.ip)

			assert.Equal(t, testCase.expectedChange, change)
			assert.Equal(t, testCase.expectedKTS, testCase.initialKTS)
		})
	}
}

func Test_keyToServer_toServersSlice(t *testing.T) {
	t.Parallel()

	kts := keyToServer{
		serverKey{vpn: vpn.OpenVPN, region: "Ecuador", name: "Server-12734-0a"}: models.Server{
			VPN:      vpn.OpenVPN,
			Hostname: "ecuador.pvt.site",
			Region:   "Ecuador",
		},
		serverKey{vpn: vpn.OpenVPN, region: "Peru", name: "Server-12734-0a"}: models.Server{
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
