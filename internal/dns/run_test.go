package dns

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

type noopLogger struct{}

func (noopLogger) Debug(string)         {}
func (noopLogger) Info(string)          {}
func (noopLogger) Infof(string, ...any) {}
func (noopLogger) Warn(string)          {}
func (noopLogger) Warnf(string, ...any) {}
func (noopLogger) Error(string)         {}

func Test_containerAddresses(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		interfaceAddrs []net.Addr
		expected       []netip.Addr
	}{
		"no_interface_addresses": {
			expected: []netip.Addr{},
		},
		"ipv4": {
			interfaceAddrs: []net.Addr{
				&net.IPNet{
					IP:   net.IP{10, 0, 0, 2},
					Mask: net.CIDRMask(24, 32),
				},
			},
			expected: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
			},
		},
		"ipv4_mapped_in_ipv6": {
			interfaceAddrs: []net.Addr{
				&net.IPNet{
					IP: net.IP{
						0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2,
					},
					Mask: net.CIDRMask(120, 128),
				},
			},
			expected: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
			},
		},
		"ipv6": {
			interfaceAddrs: []net.Addr{
				&net.IPNet{
					IP:   net.ParseIP("2001:db8::1"),
					Mask: net.CIDRMask(64, 128),
				},
			},
			expected: []netip.Addr{
				netip.MustParseAddr("2001:db8::1"),
			},
		},
		"non_ip_network_entry_skipped": {
			interfaceAddrs: []net.Addr{
				&net.IPAddr{IP: net.IP{10, 0, 0, 9}},
			},
			expected: []netip.Addr{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			addresses := containerAddresses(testCase.interfaceAddrs)

			assert.Equal(t, testCase.expected, addresses)
		})
	}
}

func Test_dropOwnAddresses(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		resolvers    []netip.Addr
		ownAddresses []netip.Addr
		expected     []netip.Addr
	}{
		"no_resolvers": {
			expected: []netip.Addr{},
		},
		"no_own_addresses": {
			resolvers: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("2001:db8::1"),
			},
			expected: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("2001:db8::1"),
			},
		},
		"own_ipv4_address_dropped": {
			resolvers: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
			},
			ownAddresses: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
			},
			expected: []netip.Addr{},
		},
		"own_ipv6_address_dropped": {
			resolvers: []netip.Addr{
				netip.MustParseAddr("2001:db8::1"),
			},
			ownAddresses: []netip.Addr{
				netip.MustParseAddr("2001:db8::1"),
			},
			expected: []netip.Addr{},
		},
		"own_ipv4_address_mapped_in_ipv6_dropped": {
			resolvers: []netip.Addr{
				netip.MustParseAddr("::ffff:10.0.0.2"),
			},
			ownAddresses: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
			},
			expected: []netip.Addr{},
		},
		"docker_embedded_dns_kept": {
			resolvers: []netip.Addr{
				netip.MustParseAddr("127.0.0.11"),
			},
			ownAddresses: []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("10.0.0.2"),
			},
			expected: []netip.Addr{
				netip.MustParseAddr("127.0.0.11"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			kept := dropOwnAddresses(testCase.resolvers,
				testCase.ownAddresses, noopLogger{})

			assert.Equal(t, testCase.expected, kept)
		})
	}
}
