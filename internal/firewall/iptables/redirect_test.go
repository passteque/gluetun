package iptables

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_makeRedirectPortInstructions(t *testing.T) {
	t.Parallel()

	const (
		sourcePort      = uint16(53)
		destinationPort = uint16(43210)
	)

	testCases := map[string]struct {
		intf         string
		remove       bool
		expectedIPv4 []string
		expectedIPv6 []string
	}{
		"wildcard_adds_local_redirect_rules": {
			intf: "*",
			expectedIPv4: []string{
				"-t nat --append PREROUTING  -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT  -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --append PREROUTING  -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT  -p udp -m udp --dport 43210 -j ACCEPT",
				"-t nat --append OUTPUT -o lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"-t nat --append OUTPUT -o lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
			},
			expectedIPv6: []string{
				"-t nat --append PREROUTING  -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT  -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --append PREROUTING  -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT  -p udp -m udp --dport 43210 -j ACCEPT",
				"-t nat --append OUTPUT -o lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"-t nat --append OUTPUT -o lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
			},
		},
		"loopback_adds_local_redirect_rules": {
			intf: "lo",
			expectedIPv4: []string{
				"-t nat --append PREROUTING -i lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i lo -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --append PREROUTING -i lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i lo -p udp -m udp --dport 43210 -j ACCEPT",
				"-t nat --append OUTPUT -o lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"-t nat --append OUTPUT -o lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
			},
			expectedIPv6: []string{
				"-t nat --append PREROUTING -i lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i lo -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --append PREROUTING -i lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i lo -p udp -m udp --dport 43210 -j ACCEPT",
				"-t nat --append OUTPUT -o lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"-t nat --append OUTPUT -o lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
			},
		},
		"vpn_interface_only_redirects_incoming_traffic": {
			intf: "tun0",
			expectedIPv4: []string{
				"-t nat --append PREROUTING -i tun0 -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i tun0 -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --append PREROUTING -i tun0 -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i tun0 -p udp -m udp --dport 43210 -j ACCEPT",
			},
			expectedIPv6: []string{
				"-t nat --append PREROUTING -i tun0 -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i tun0 -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --append PREROUTING -i tun0 -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--append INPUT -i tun0 -p udp -m udp --dport 43210 -j ACCEPT",
			},
		},
		"wildcard_remove_deletes_local_redirect_rules": {
			intf:   "*",
			remove: true,
			expectedIPv4: []string{
				"-t nat --delete PREROUTING  -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--delete INPUT  -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --delete PREROUTING  -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--delete INPUT  -p udp -m udp --dport 43210 -j ACCEPT",
				"-t nat --delete OUTPUT -o lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"-t nat --delete OUTPUT -o lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
			},
			expectedIPv6: []string{
				"-t nat --delete PREROUTING  -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"--delete INPUT  -p tcp -m tcp --dport 43210 -j ACCEPT",
				"-t nat --delete PREROUTING  -p udp --dport 53 -j REDIRECT --to-ports 43210",
				"--delete INPUT  -p udp -m udp --dport 43210 -j ACCEPT",
				"-t nat --delete OUTPUT -o lo -p tcp --dport 53 -j REDIRECT --to-ports 43210",
				"-t nat --delete OUTPUT -o lo -p udp --dport 53 -j REDIRECT --to-ports 43210",
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ipv4, ipv6 := makeRedirectPortInstructions(
				testCase.intf, sourcePort, destinationPort, testCase.remove)

			assert.Equal(t, testCase.expectedIPv4, ipv4)
			assert.Equal(t, testCase.expectedIPv6, ipv6)
		})
	}
}
