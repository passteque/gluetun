package dns

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_selectLocalResolvers(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		configuredResolvers   []netip.AddrPort
		autoDetectedResolvers []netip.Addr
		expectedResolvers     []netip.AddrPort
	}{
		"none": {
			expectedResolvers: []netip.AddrPort{},
		},
		"auto_detected_only": {
			autoDetectedResolvers: []netip.Addr{
				netip.MustParseAddr("127.0.0.11"),
				netip.MustParseAddr("192.168.1.1"),
			},
			expectedResolvers: []netip.AddrPort{
				netip.MustParseAddrPort("127.0.0.11:53"),
				netip.MustParseAddrPort("192.168.1.1:53"),
			},
		},
		"configured_only": {
			configuredResolvers: []netip.AddrPort{
				netip.MustParseAddrPort("192.168.1.1:5353"),
			},
			expectedResolvers: []netip.AddrPort{
				netip.MustParseAddrPort("192.168.1.1:5353"),
			},
		},
		"configured_overrides_auto_detected": {
			configuredResolvers: []netip.AddrPort{
				netip.MustParseAddrPort("10.0.0.53:5353"),
			},
			autoDetectedResolvers: []netip.Addr{
				netip.MustParseAddr("127.0.0.11"),
			},
			expectedResolvers: []netip.AddrPort{
				netip.MustParseAddrPort("10.0.0.53:5353"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			resolvers := selectLocalResolvers(testCase.configuredResolvers, testCase.autoDetectedResolvers)

			assert.Equal(t, testCase.expectedResolvers, resolvers)
		})
	}
}
