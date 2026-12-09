package vpn

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/stretchr/testify/assert"
)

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
