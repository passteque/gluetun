package netlink

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"
)

func Test_isUnusableRouteType(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		routeType uint8
		expected  bool
	}{
		"unreachable": {routeTypeUnreachable, true},
		"prohibit":    {routeTypeProhibit, true},
		"blackhole":   {routeTypeBlackhole, true},
		// Linux route types that can deliver packets, see
		// include/uapi/linux/rtnetlink.h.
		"unspecified": {0, false},
		"unicast":     {1, false},
		"local":       {2, false},
		"broadcast":   {3, false},
		"anycast":     {4, false},
		"multicast":   {5, false},
		"throw":       {9, false},
		"nat":         {10, false},
		"xresolve":    {11, false},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, testCase.expected,
				isUnusableRouteType(testCase.routeType))
		})
	}
}

func Test_isIPv6SupportEvidence(t *testing.T) {
	t.Parallel()

	// Linux route types, see include/uapi/linux/rtnetlink.h.
	const (
		typeUnicast   uint8 = 1
		typeLocal     uint8 = 2
		typeMulticast uint8 = 5
	)

	testCases := map[string]struct {
		route    Route
		expected bool
	}{
		"default_route_no_destination": {
			route:    Route{Type: typeUnicast},
			expected: true,
		},
		"default_route_unspecified_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("::/0"),
				Type: typeUnicast,
			},
			expected: true,
		},
		"global_unicast_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("2a01:4f8:1234::/64"),
				Type: typeUnicast,
			},
			expected: true,
		},
		"unique_local_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("fd42:bd4c:c56d::/64"),
				Type: typeUnicast,
			},
			expected: true,
		},
		"link_local_destination": {
			// Only route of a container of an IPv4-only network, see
			// https://github.com/passteque/gluetun/issues/3586
			route: Route{
				Dst:  netip.MustParsePrefix("fe80::/64"),
				Type: typeUnicast,
			},
			expected: true,
		},
		"link_local_address_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("fe80::42:acff:fe11:2/128"),
				Type: typeLocal,
			},
			expected: true,
		},
		"multicast_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("ff00::/8"),
				Type: typeMulticast,
			},
			expected: true,
		},
		"loopback_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("::1/128"),
				Type: typeLocal,
			},
			expected: false,
		},
		"ipv4_destination": {
			route: Route{
				Dst:  netip.MustParsePrefix("172.20.0.0/16"),
				Type: typeUnicast,
			},
			expected: false,
		},
		"ipv4_source": {
			route: Route{
				Src:  netip.MustParsePrefix("172.20.0.2/32"),
				Type: typeUnicast,
			},
			expected: false,
		},
		"unreachable_type": {
			route: Route{
				Dst:  netip.MustParsePrefix("2a01:4f8:1234::/64"),
				Type: routeTypeUnreachable,
			},
			expected: false,
		},
		"prohibit_type": {
			route: Route{
				Dst:  netip.MustParsePrefix("2a01:4f8:1234::/64"),
				Type: routeTypeProhibit,
			},
			expected: false,
		},
		"blackhole_type": {
			route: Route{
				Dst:  netip.MustParsePrefix("2a01:4f8:1234::/64"),
				Type: routeTypeBlackhole,
			},
			expected: false,
		},
		"link_local_destination_unreachable_type": {
			route: Route{
				Dst:  netip.MustParsePrefix("fe80::/64"),
				Type: routeTypeUnreachable,
			},
			expected: false,
		},
		"ipv4_source_ipv6_destination": {
			route: Route{
				Src:  netip.MustParsePrefix("172.20.0.2/32"),
				Dst:  netip.MustParsePrefix("2a01:4f8:1234::/64"),
				Type: typeUnicast,
			},
			expected: false,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, testCase.expected, isIPv6SupportEvidence(testCase.route))
		})
	}
}

func isIPv6LocallySupported() bool {
	dialer := net.Dialer{Timeout: time.Millisecond}
	conn, err := dialer.Dial("tcp6", "[::1]:9999")
	if err == nil {
		// Something listens on the port, so IPv6 works locally.
		_ = conn.Close()
		return true
	}
	return !strings.HasSuffix(err.Error(), "connect: cannot assign requested address")
}

// plainDial dials the address without any firewall rule in place, and returns
// the error of the dial, or nil when the address is reachable. The machine
// running the tests may have no access to the IPv6 Internet, and the reason
// depends on it: no IPv6 source address, no IPv6 route, or a connection
// refused by a middlebox. Comparing the outcome of dialAddrThroughFirewall
// with this one asserts the accepted output rule does not change it, wherever
// the test runs.
func plainDial(t *testing.T, addrPort netip.AddrPort) (dialErr error) {
	t.Helper()

	const protocol = "tcp"
	dialer := &net.Dialer{Timeout: time.Second}
	conn, dialErr := dialer.Dial(protocol, addrPort.String())
	if dialErr != nil {
		return dialErr
	}

	err := conn.Close()
	require.NoError(t, err, "closing the connection used to probe the address")
	return nil
}

// Susceptible to TOCTOU but it should be fine for the use case.
func findAvailableTCPPort(t *testing.T) (port uint16) {
	t.Helper()

	config := &net.ListenConfig{}
	listener, err := config.Listen(context.Background(), "tcp", "localhost:0")
	require.NoError(t, err)

	addr := listener.Addr().String()
	err = listener.Close()
	require.NoError(t, err)

	addrPort, err := netip.ParseAddrPort(addr)
	require.NoError(t, err)

	return addrPort.Port()
}

func Test_dialAddrThroughFirewall(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		getIPv6CheckAddr  func(t *testing.T) netip.AddrPort
		firewallAddErr    error
		firewallRemoveErr error
		errMessageRegex   func() string
		// expectPlainDialErr expects the error of the dial to be the one of a
		// dial made without any firewall rule. Set it for an address only
		// reachable through the IPv6 Internet, which the machine running the
		// tests may have no access to.
		expectPlainDialErr bool
	}{
		"cloudflare.com": {
			getIPv6CheckAddr: func(_ *testing.T) netip.AddrPort {
				return netip.MustParseAddrPort("[2606:4700::6810:84e5]:443")
			},
			expectPlainDialErr: true,
		},
		"local_server": {
			getIPv6CheckAddr: func(t *testing.T) netip.AddrPort {
				t.Helper()

				network := "tcp6"
				loopback := netip.MustParseAddr("::1")
				if !isIPv6LocallySupported() {
					network = "tcp4"
					loopback = netip.MustParseAddr("127.0.0.1")
				}

				listener, err := net.ListenTCP(network, nil)
				require.NoError(t, err)
				t.Cleanup(func() {
					err := listener.Close()
					require.NoError(t, err)
				})
				addrPort := netip.MustParseAddrPort(listener.Addr().String())
				return netip.AddrPortFrom(loopback, addrPort.Port())
			},
		},
		"no_local_server": {
			getIPv6CheckAddr: func(t *testing.T) netip.AddrPort {
				t.Helper()

				loopback := netip.MustParseAddr("::1")
				if !isIPv6LocallySupported() {
					loopback = netip.MustParseAddr("127.0.0.1")
				}

				availablePort := findAvailableTCPPort(t)
				return netip.AddrPortFrom(loopback, availablePort)
			},
			errMessageRegex: func() string {
				return "dialing: dial tcp (\\[::1\\]|127\\.0\\.0\\.1):[1-9][0-9]{1,4}: " +
					"connect: connection refused"
			},
		},
		"firewall_add_error": {
			firewallAddErr: errors.New("test error"),
			errMessageRegex: func() string {
				return "accepting output traffic: test error"
			},
		},
		"firewall_remove_error": {
			getIPv6CheckAddr: func(t *testing.T) netip.AddrPort {
				t.Helper()

				network := "tcp4"
				loopback := netip.MustParseAddr("127.0.0.1")
				listener, err := net.ListenTCP(network, nil)
				require.NoError(t, err)
				t.Cleanup(func() {
					err := listener.Close()
					require.NoError(t, err)
				})
				addrPort := netip.MustParseAddrPort(listener.Addr().String())
				return netip.AddrPortFrom(loopback, addrPort.Port())
			},
			firewallRemoveErr: errors.New("test error"),
			errMessageRegex: func() string {
				return "removing output traffic rule: test error"
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			var checkAddr netip.AddrPort
			if testCase.getIPv6CheckAddr != nil {
				checkAddr = testCase.getIPv6CheckAddr(t)
			}

			ctx := context.Background()
			const intf = "eth0"
			firewall := NewMockFirewall(ctrl)
			call := firewall.EXPECT().AcceptOutput(ctx, "tcp", intf,
				checkAddr.Addr(), checkAddr.Port(), false).
				Return(testCase.firewallAddErr)
			if testCase.firewallAddErr == nil {
				firewall.EXPECT().AcceptOutput(ctx, "tcp", intf,
					checkAddr.Addr(), checkAddr.Port(), true).
					Return(testCase.firewallRemoveErr).After(call)
			}

			err := dialAddrThroughFirewall(ctx, intf, checkAddr, firewall)
			var errMessageRegex string
			switch {
			case testCase.expectPlainDialErr:
				if plainDialErr := plainDial(t, checkAddr); plainDialErr != nil {
					errMessageRegex = "dialing: " + regexp.QuoteMeta(plainDialErr.Error())
				}
			case testCase.errMessageRegex != nil:
				errMessageRegex = testCase.errMessageRegex()
			}
			if errMessageRegex == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Regexp(t, errMessageRegex, err.Error())
			}
		})
	}
}
