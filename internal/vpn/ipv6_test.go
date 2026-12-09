package vpn

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
)

func Test_ipv6ProbeAddresses(t *testing.T) {
	t.Parallel()

	const httpsPort = 443

	testCases := map[string]struct {
		checkAddresses []netip.AddrPort
		targets        []netip.AddrPort
	}{
		"no_check_address": {
			targets: []netip.AddrPort{},
		},
		"ipv4_check_address_ignored": {
			checkAddresses: []netip.AddrPort{
				netip.MustParseAddrPort("8.8.8.8:53"),
			},
			targets: []netip.AddrPort{},
		},
		"https_port_added": {
			checkAddresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2001:4860:4860::8888]:53"),
			},
			targets: []netip.AddrPort{
				netip.MustParseAddrPort("[2001:4860:4860::8888]:53"),
				netip.AddrPortFrom(netip.MustParseAddr("2001:4860:4860::8888"), httpsPort),
			},
		},
		"https_port_not_duplicated": {
			checkAddresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			},
			targets: []netip.AddrPort{
				netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			},
		},
		"mixed_check_addresses": {
			checkAddresses: []netip.AddrPort{
				netip.MustParseAddrPort("8.8.8.8:53"),
				netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
			},
			targets: []netip.AddrPort{
				netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
				netip.AddrPortFrom(netip.MustParseAddr("2606:4700:4700::1111"), httpsPort),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			targets := ipv6ProbeAddresses(testCase.checkAddresses)

			assert.Equal(t, testCase.targets, targets)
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
		"ipv4_default_destination": {
			route: netlink.Route{
				LinkIndex: tunnelIndex,
				Dst:       netip.MustParsePrefix("0.0.0.0/0"),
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
