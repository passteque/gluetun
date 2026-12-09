package vpn

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
)

func Test_onlyIPv6Addresses(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		addresses     []netip.AddrPort
		ipv6Addresses []netip.AddrPort
	}{
		"no_address": {
			ipv6Addresses: []netip.AddrPort{},
		},
		"ipv4_address_ignored": {
			addresses: []netip.AddrPort{
				netip.MustParseAddrPort("8.8.8.8:53"),
			},
			ipv6Addresses: []netip.AddrPort{},
		},
		"ipv6_address_kept": {
			addresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2001:4860:4860::8888]:53"),
			},
			ipv6Addresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2001:4860:4860::8888]:53"),
			},
		},
		"mixed_addresses": {
			addresses: []netip.AddrPort{
				netip.MustParseAddrPort("8.8.8.8:53"),
				netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			},
			ipv6Addresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ipv6Addresses := onlyIPv6Addresses(testCase.addresses)

			assert.Equal(t, testCase.ipv6Addresses, ipv6Addresses)
		})
	}
}

func Test_isIPv6DefaultRoute(t *testing.T) {
	t.Parallel()

	const tunnelIndex = uint32(3)

	testCases := map[string]struct {
		route     netlink.Route
		isDefault bool
	}{
		"no_destination": {
			route:     netlink.Route{LinkIndex: tunnelIndex},
			isDefault: true,
		},
		"all_zeros_destination": {
			route: netlink.Route{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("::/0"),
			},
			isDefault: true,
		},
		"prefixed_destination": {
			route: netlink.Route{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("2001:db8::/32"),
			},
		},
		"loopback_destination": {
			route: netlink.Route{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("::1/128"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			isDefault := isIPv6DefaultRoute(testCase.route)

			assert.Equal(t, testCase.isDefault, isDefault)
		})
	}
}
