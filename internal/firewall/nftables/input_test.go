//go:build linux

package nftables

import (
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Firewall_AcceptInputThroughInterface(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		intf     string
		expected []expr.Any
	}{
		"named_interface": {
			intf: "eth0",
			expected: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("eth0\x00")},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		},
		"empty_interface": {
			expected: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
		},
		"all_interface": {
			intf:     "*",
			expected: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			table, inputChain, _ := expectNewGluetunTable(mockConn)

			expectedRule := &nftables.Rule{
				Table: table,
				Chain: inputChain,
				Exprs: testCase.expected,
			}
			require.NoError(t, stampRule(expectedRule))
			mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
			mockConn.EXPECT().Flush().Return(nil)

			err := firewall.AcceptInputThroughInterface(t.Context(), testCase.intf)

			assert.NoError(t, err)
			assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
		})
	}
}

func Test_Firewall_AcceptInputToPort(t *testing.T) {
	t.Parallel()

	const port uint16 = 443

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			intf string
		}{
			"no_interface":   {},
			"with_interface": {intf: "tun0"},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				table, inputChain, _ := expectNewGluetunTable(mockConn)

				tcpExprs := append(inputInterfaceExprs(testCase.intf), protocolExprs(protocolTCP)...)
				tcpExprs = append(tcpExprs, destinationPortExprs(port)...)
				tcpExprs = append(tcpExprs, &expr.Verdict{Kind: expr.VerdictAccept})
				tcpRule := &nftables.Rule{Table: table, Chain: inputChain, Exprs: tcpExprs}
				require.NoError(t, stampRule(tcpRule))
				mockConn.EXPECT().AddRule(tcpRule).Return(tcpRule)

				udpExprs := append(inputInterfaceExprs(testCase.intf), protocolExprs(protocolUDP)...)
				udpExprs = append(udpExprs, destinationPortExprs(port)...)
				udpExprs = append(udpExprs, &expr.Verdict{Kind: expr.VerdictAccept})
				udpRule := &nftables.Rule{Table: table, Chain: inputChain, Exprs: udpExprs}
				require.NoError(t, stampRule(udpRule))
				mockConn.EXPECT().AddRule(udpRule).Return(udpRule)

				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.AcceptInputToPort(t.Context(), testCase.intf, port, false)

				assert.NoError(t, err)
				assert.Equal(t, []*nftables.Rule{tcpRule, udpRule}, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		const intf = "tun0"

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, inputChain, _ := expectNewGluetunTable(mockConn)

		// Rules added by a previous call, tracked for removal.
		tcpExprs := append(inputInterfaceExprs(intf), protocolExprs(protocolTCP)...)
		tcpExprs = append(tcpExprs, destinationPortExprs(port)...)
		tcpExprs = append(tcpExprs, &expr.Verdict{Kind: expr.VerdictAccept})
		tcpRule := &nftables.Rule{Table: table, Chain: inputChain, Exprs: tcpExprs}
		require.NoError(t, stampRule(tcpRule))
		udpExprs := append(inputInterfaceExprs(intf), protocolExprs(protocolUDP)...)
		udpExprs = append(udpExprs, destinationPortExprs(port)...)
		udpExprs = append(udpExprs, &expr.Verdict{Kind: expr.VerdictAccept})
		udpRule := &nftables.Rule{Table: table, Chain: inputChain, Exprs: udpExprs}
		require.NoError(t, stampRule(udpRule))
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: []*nftables.Rule{tcpRule, udpRule},
		}

		// The kernel returns the rules as they were added, with a handle.
		tcpKernelRule := &nftables.Rule{
			Table: table, Chain: inputChain, Handle: 1,
			Exprs: tcpExprs, UserData: tcpRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, inputChain).
			Return([]*nftables.Rule{tcpKernelRule}, nil)
		mockConn.EXPECT().DelRule(tcpKernelRule).Return(nil)
		udpKernelRule := &nftables.Rule{
			Table: table, Chain: inputChain, Handle: 2,
			Exprs: udpExprs, UserData: udpRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, inputChain).
			Return([]*nftables.Rule{udpKernelRule}, nil)
		mockConn.EXPECT().DelRule(udpKernelRule).Return(nil)

		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptInputToPort(t.Context(), intf, port, true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}

func Test_Firewall_AcceptInputToSubnet(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		intf   string
		subnet netip.Prefix
	}{
		"ipv4_with_interface": {
			intf:   "tun0",
			subnet: netip.MustParsePrefix("10.0.0.0/8"),
		},
		"ipv6_no_interface": {
			subnet: netip.MustParsePrefix("fd00::/8"),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			table, inputChain, _ := expectNewGluetunTable(mockConn)

			expectedExprs := append(inputInterfaceExprs(testCase.intf),
				destinationSubnetExprs(testCase.subnet)...)
			expectedExprs = append(expectedExprs, &expr.Verdict{Kind: expr.VerdictAccept})
			expectedRule := &nftables.Rule{
				Table: table,
				Chain: inputChain,
				Exprs: expectedExprs,
			}
			require.NoError(t, stampRule(expectedRule))
			mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
			mockConn.EXPECT().Flush().Return(nil)

			err := firewall.AcceptInputToSubnet(t.Context(), testCase.intf, testCase.subnet)

			assert.NoError(t, err)
			assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
		})
	}
}

func Test_Firewall_AcceptIpv6MulticastInput(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		intf string
	}{
		"named_interface": {intf: "eth0"},
		"empty_interface": {},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			table, inputChain, _ := expectNewGluetunTable(mockConn)

			// ff02::1:ff00:0/104 is a subset of the solicited-node multicast
			// space, see AcceptIpv6MulticastInput.
			const ipv6MulticastPrefix = "ff02::1:ff00:0/104"
			prefix := netip.MustParsePrefix(ipv6MulticastPrefix)
			expectedExprs := append(inputInterfaceExprs(testCase.intf),
				destinationSubnetExprs(prefix)...)
			expectedExprs = append(expectedExprs, &expr.Verdict{Kind: expr.VerdictAccept})
			expectedRule := &nftables.Rule{
				Table: table,
				Chain: inputChain,
				Exprs: expectedExprs,
			}
			require.NoError(t, stampRule(expectedRule))
			mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
			mockConn.EXPECT().Flush().Return(nil)

			err := firewall.AcceptIpv6MulticastInput(t.Context(), testCase.intf)

			assert.NoError(t, err)
			assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
		})
	}
}
