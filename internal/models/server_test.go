package models

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/stretchr/testify/assert"
)

func Test_Server_Equal(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		a     *Server
		b     Server
		equal bool
	}{
		"same IPs": {
			a: &Server{
				IPs: []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
			},
			b: Server{
				IPs: []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
			},
			equal: true,
		},
		"same IP strings": {
			a: &Server{
				IPs: []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
			},
			b: Server{
				IPs: []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
			},
			equal: true,
		},
		"different IPs": {
			a: &Server{
				IPs: []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4}), netip.AddrFrom4([4]byte{2, 3, 4, 5})},
			},
			b: Server{
				IPs: []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4}), netip.AddrFrom4([4]byte{1, 2, 3, 4})},
			},
		},
		"all fields equal": {
			a: &Server{
				VPN:              "vpn",
				Country:          "country",
				Region:           "region",
				City:             "city",
				ISP:              "isp",
				Owned:            true,
				Number:           1,
				ServerName:       "server_name",
				Hostname:         "hostname",
				TCP:              true,
				UDP:              true,
				TCPPorts:         []uint16{123, 456},
				UDPPorts:         []uint16{678, 901},
				OvpnX509:         "x509",
				RetroLoc:         "retroloc",
				MultiHop:         true,
				WgPubKey:         "wgpubkey",
				Free:             true,
				Stream:           true,
				SecureCore:       true,
				Tor:              true,
				PortForward:      true,
				QuantumResistant: true,
				Obfuscated:       true,
				IPs:              []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
				Keep:             true,
			},
			b: Server{
				VPN:              "vpn",
				Country:          "country",
				Region:           "region",
				City:             "city",
				ISP:              "isp",
				Owned:            true,
				Number:           1,
				ServerName:       "server_name",
				Hostname:         "hostname",
				TCP:              true,
				UDP:              true,
				TCPPorts:         []uint16{456, 123},
				UDPPorts:         []uint16{901, 678},
				OvpnX509:         "x509",
				RetroLoc:         "retroloc",
				MultiHop:         true,
				WgPubKey:         "wgpubkey",
				Free:             true,
				Stream:           true,
				SecureCore:       true,
				Tor:              true,
				PortForward:      true,
				QuantumResistant: true,
				Obfuscated:       true,
				IPs:              []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
				Keep:             true,
			},
			equal: true,
		},
		"different field": {
			a: &Server{
				VPN: "vpn",
			},
			b: Server{
				VPN: "other vpn",
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ipsOfANotNil := testCase.a.IPs != nil
			ipsOfBNotNil := testCase.b.IPs != nil

			equal := testCase.a.Equal(testCase.b)

			assert.Equal(t, testCase.equal, equal)

			// Ensure IPs field is not modified
			if ipsOfANotNil {
				assert.NotNil(t, testCase.a)
			}
			if ipsOfBNotNil {
				assert.NotNil(t, testCase.b)
			}
		})
	}
}

func Test_Server_HasMinimumInformation_dynamicWireguard(t *testing.T) {
	t.Parallel()

	server := Server{
		VPN:              vpn.Wireguard,
		ServerName:       "vancouver439",
		WireguardDynamic: true,
		IPs:              []netip.Addr{netip.MustParseAddr("198.51.100.2")},
	}

	err := server.HasMinimumInformation()

	assert.NoError(t, err)
}

func Test_Server_Key(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		server      Server
		expectedKey string
	}{
		"empty_server": {
			server:      Server{},
			expectedKey: "---",
		},
		"wireguard_without_tcp_nor_udp": {
			server: Server{
				VPN:      vpn.Wireguard,
				Hostname: "de1.example.net",
			},
			expectedKey: "wireguard--de1.example.net-",
		},
		"openvpn_tcp_only": {
			server: Server{
				VPN:      vpn.OpenVPN,
				TCP:      true,
				Hostname: "ecuador.pvt.site",
			},
			expectedKey: "openvpn-tcp-ecuador.pvt.site-",
		},
		"openvpn_tcp_and_udp_with_server_name": {
			server: Server{
				VPN:        vpn.OpenVPN,
				TCP:        true,
				UDP:        true,
				Hostname:   "ecuador.pvt.site",
				ServerName: "Server-12734-0a",
			},
			expectedKey: "openvpn-tcp-udp-ecuador.pvt.site-Server-12734-0a",
		},
		// The certificate common name is shared by distinct regions, only the
		// hostname differs from the previous test case, and so does the key.
		"openvpn_same_server_name_in_another_region": {
			server: Server{
				VPN:        vpn.OpenVPN,
				TCP:        true,
				UDP:        true,
				Hostname:   "peru.pvt.site",
				ServerName: "Server-12734-0a",
			},
			expectedKey: "openvpn-tcp-udp-peru.pvt.site-Server-12734-0a",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			key := testCase.server.Key()

			assert.Equal(t, testCase.expectedKey, key)
		})
	}
}
