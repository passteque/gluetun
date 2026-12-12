package settings

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_IPV6_validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings   IPv6
		errMessage string
	}{
		"valid_check_addresses": {
			settings: IPv6{CheckAddresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2001:4860:4860::8888]:53"),
				netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			}},
		},
		"no_check_address": {
			errMessage: "at least one check address must be set",
		},
		"ipv4_check_address": {
			settings: IPv6{CheckAddresses: []netip.AddrPort{
				netip.MustParseAddrPort("[2001:4860:4860::8888]:53"),
				netip.MustParseAddrPort("8.8.8.8:53"),
			}},
			errMessage: "check address 8.8.8.8:53 must be an IPv6 address",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := testCase.settings.validate()

			if testCase.errMessage == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, testCase.errMessage)
		})
	}
}
