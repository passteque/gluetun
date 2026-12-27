//go:build linux

package nftables

import (
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// expected-value builders mirroring the production composition order.

func expectedMulticastExprs(intf string) []expr.Any {
	const ipv6MulticastPrefix = "ff02::1:ff00:0/104"
	exprs := append(outputInterfaceExprs(intf), destinationSubnetExprs(netip.MustParsePrefix(ipv6MulticastPrefix))...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

func expectedVPNExprs(t *testing.T, intf string, connection models.Connection) []expr.Any {
	t.Helper()
	protocol, err := parseProtocol(connection.Protocol)
	require.NoError(t, err)
	exprs := append(outputInterfaceExprs(intf), destinationIPExprs(connection.IP)...)
	exprs = append(exprs, protocolExprs(protocol)...)
	exprs = append(exprs, destinationPortExprs(connection.Port)...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

func expectedOutputExprs(t *testing.T, protocol, intf string,
	ip netip.Addr, port uint16,
) []expr.Any {
	t.Helper()
	protocolNumber, err := parseProtocol(protocol)
	require.NoError(t, err)
	exprs := append(outputInterfaceExprs(intf), destinationIPExprs(ip)...)
	exprs = append(exprs, protocolExprs(protocolNumber)...)
	exprs = append(exprs, destinationPortExprs(port)...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

func expectedOutputIPPortExprs(t *testing.T, protocol, intf string,
	source, destination netip.AddrPort,
) []expr.Any {
	t.Helper()
	protocolNumber, err := parseProtocol(protocol)
	require.NoError(t, err)
	exprs := append(outputInterfaceExprs(intf), sourceIPExprs(source.Addr())...)
	exprs = append(exprs, destinationIPExprs(destination.Addr())...)
	exprs = append(exprs, protocolExprs(protocolNumber)...)
	exprs = append(exprs, sourcePortExprs(source.Port())...)
	exprs = append(exprs, destinationPortExprs(destination.Port())...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

func expectedOutputSubnetExprs(intf string, assignedIP netip.Addr, subnet netip.Prefix) []expr.Any {
	exprs := append(outputInterfaceExprs(intf), sourceIPExprs(assignedIP)...)
	exprs = append(exprs, destinationSubnetExprs(subnet)...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

func expectedOutputIntfExprs(intf string) []expr.Any {
	return append(outputInterfaceExprs(intf), &expr.Verdict{Kind: expr.VerdictAccept})
}

// expectNewGluetunTable expects the creation of the gluetun table and of its
// three base chains, and returns them.
func expectNewGluetunTable(mockConn *MockConn) (
	table *nftables.Table, inputChain, outputChain *nftables.Chain,
) {
	table = &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	inputChain = newBaseChain(table, inputChainName, nftables.ChainHookInput, nil)
	forwardChain := newBaseChain(table, forwardChainName, nftables.ChainHookForward, nil)
	outputChain = newBaseChain(table, outputChainName, nftables.ChainHookOutput, nil)
	mockConn.EXPECT().ListTables().Return(nil, nil)
	mockConn.EXPECT().AddTable(table).Return(table)
	mockConn.EXPECT().AddChain(inputChain).Return(inputChain)
	mockConn.EXPECT().AddChain(forwardChain).Return(forwardChain)
	mockConn.EXPECT().AddChain(outputChain).Return(outputChain)
	return table, inputChain, outputChain
}

// expectExistingGluetunTable expects an existing gluetun table with its three
// base chains, and returns them.
func expectExistingGluetunTable(mockConn *MockConn) (
	table *nftables.Table, inputChain, outputChain *nftables.Chain,
) {
	table = &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	inputChain = newBaseChain(table, inputChainName, nftables.ChainHookInput, nil)
	forwardChain := newBaseChain(table, forwardChainName, nftables.ChainHookForward, nil)
	outputChain = newBaseChain(table, outputChainName, nftables.ChainHookOutput, nil)
	mockConn.EXPECT().ListTables().Return([]*nftables.Table{table}, nil)
	mockConn.EXPECT().ListChains().Return(
		[]*nftables.Chain{inputChain, forwardChain, outputChain}, nil)
	return table, inputChain, outputChain
}

func Test_Firewall_AcceptIpv6MulticastOutput(t *testing.T) {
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

			table, _, outputChain := expectNewGluetunTable(mockConn)

			expectedRule := &nftables.Rule{
				Table: table,
				Chain: outputChain,
				Exprs: expectedMulticastExprs(testCase.intf),
			}
			require.NoError(t, stampRule(expectedRule))
			mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
			mockConn.EXPECT().Flush().Return(nil)

			err := firewall.AcceptIpv6MulticastOutput(t.Context(), testCase.intf)

			assert.NoError(t, err)
			assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
		})
	}
}

func Test_Firewall_AcceptOutputTrafficToVPN(t *testing.T) {
	t.Parallel()

	connection := models.Connection{
		Type:     "wireguard",
		IP:       netip.MustParseAddr("10.8.0.1"),
		Port:     51820,
		Protocol: "udp",
	}

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			intf string
		}{
			"with_interface": {intf: "tun0"},
			"no_interface":   {},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				table, _, outputChain := expectNewGluetunTable(mockConn)

				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedVPNExprs(t, testCase.intf, connection),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.AcceptOutputTrafficToVPN(t.Context(), testCase.intf, connection, false)

				assert.NoError(t, err)
				assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, _, outputChain := expectExistingGluetunTable(mockConn)

		expectedExprs := expectedVPNExprs(t, "tun0", connection)
		trackedRule := &nftables.Rule{Table: table, Chain: outputChain, Exprs: expectedExprs}
		require.NoError(t, stampRule(trackedRule))
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: []*nftables.Rule{trackedRule},
		}

		kernelRule := &nftables.Rule{
			Table: table, Chain: outputChain, Handle: 42,
			Exprs: expectedExprs, UserData: trackedRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, outputChain).
			Return([]*nftables.Rule{kernelRule}, nil)
		mockConn.EXPECT().DelRule(kernelRule).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptOutputTrafficToVPN(t.Context(), "tun0", connection, true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}

func Test_Firewall_AcceptOutput(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			protocol      string
			intf          string
			ip            netip.Addr
			port          uint16
			expectedError string
		}{
			"tcp_ipv4_with_interface": {
				protocol: "tcp", intf: "tun0",
				ip: netip.MustParseAddr("8.8.8.8"), port: 443,
			},
			"udp_ipv4_no_interface": {
				protocol: "udp",
				ip:       netip.MustParseAddr("1.1.1.1"), port: 53,
			},
			"tcp_ipv6": {
				protocol: "tcp",
				ip:       netip.MustParseAddr("2001:4860:4860::8888"), port: 443,
			},
			"invalid_protocol": {
				protocol: "icmp",
				ip:       netip.MustParseAddr("8.8.8.8"), port: 443,
				expectedError: "parsing protocol: unsupported protocol: icmp",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.expectedError != "" {
					err := firewall.AcceptOutput(t.Context(), testCase.protocol, testCase.intf,
						testCase.ip, testCase.port, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				table, _, outputChain := expectNewGluetunTable(mockConn)

				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedOutputExprs(t, testCase.protocol, testCase.intf,
						testCase.ip, testCase.port),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.AcceptOutput(t.Context(), testCase.protocol, testCase.intf,
					testCase.ip, testCase.port, false)

				assert.NoError(t, err)
				assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, _, outputChain := expectExistingGluetunTable(mockConn)

		expectedExprs := expectedOutputExprs(t, "tcp", "tun0",
			netip.MustParseAddr("8.8.8.8"), 443)
		trackedRule := &nftables.Rule{Table: table, Chain: outputChain, Exprs: expectedExprs}
		require.NoError(t, stampRule(trackedRule))
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: []*nftables.Rule{trackedRule},
		}

		kernelRule := &nftables.Rule{
			Table: table, Chain: outputChain, Handle: 42,
			Exprs: expectedExprs, UserData: trackedRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, outputChain).
			Return([]*nftables.Rule{kernelRule}, nil)
		mockConn.EXPECT().DelRule(kernelRule).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptOutput(t.Context(), "tcp", "tun0",
			netip.MustParseAddr("8.8.8.8"), 443, true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}

func Test_Firewall_AcceptOutputFromIPPortToIPPort(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			protocol      string
			intf          string
			source        netip.AddrPort
			destination   netip.AddrPort
			expectedError string
		}{
			"udp_with_interface": {
				protocol: "udp", intf: "tun0",
				source:      netip.MustParseAddrPort("10.8.0.2:44444"),
				destination: netip.MustParseAddrPort("10.8.0.1:51820"),
			},
			"tcp_no_interface": {
				protocol:    "tcp",
				source:      netip.MustParseAddrPort("10.8.0.2:44444"),
				destination: netip.MustParseAddrPort("10.8.0.1:51820"),
			},
			"mixed_address_families": {
				protocol:      "tcp",
				source:        netip.MustParseAddrPort("10.8.0.2:44444"),
				destination:   netip.MustParseAddrPort("[fd00::1]:51820"),
				expectedError: "source and destination address families do not match",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.expectedError != "" {
					err := firewall.AcceptOutputFromIPPortToIPPort(t.Context(), testCase.protocol,
						testCase.intf, testCase.source, testCase.destination, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				table, _, outputChain := expectNewGluetunTable(mockConn)

				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedOutputIPPortExprs(t, testCase.protocol, testCase.intf,
						testCase.source, testCase.destination),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.AcceptOutputFromIPPortToIPPort(t.Context(), testCase.protocol,
					testCase.intf, testCase.source, testCase.destination, false)

				assert.NoError(t, err)
				assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, _, outputChain := expectExistingGluetunTable(mockConn)

		expectedExprs := expectedOutputIPPortExprs(t, "udp", "tun0",
			netip.MustParseAddrPort("10.8.0.2:44444"),
			netip.MustParseAddrPort("10.8.0.1:51820"))
		trackedRule := &nftables.Rule{Table: table, Chain: outputChain, Exprs: expectedExprs}
		require.NoError(t, stampRule(trackedRule))
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: []*nftables.Rule{trackedRule},
		}

		kernelRule := &nftables.Rule{
			Table: table, Chain: outputChain, Handle: 42,
			Exprs: expectedExprs, UserData: trackedRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, outputChain).
			Return([]*nftables.Rule{kernelRule}, nil)
		mockConn.EXPECT().DelRule(kernelRule).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptOutputFromIPPortToIPPort(t.Context(), "udp", "tun0",
			netip.MustParseAddrPort("10.8.0.2:44444"),
			netip.MustParseAddrPort("10.8.0.1:51820"), true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}

func Test_Firewall_AcceptOutputFromIPToSubnet(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			intf          string
			assignedIP    netip.Addr
			subnet        netip.Prefix
			expectedError string
		}{
			"ipv4_with_interface": {
				intf:       "tun0",
				assignedIP: netip.MustParseAddr("10.8.0.2"),
				subnet:     netip.MustParsePrefix("192.168.0.0/16"),
			},
			"ipv6_no_interface": {
				assignedIP: netip.MustParseAddr("fd00::2"),
				subnet:     netip.MustParsePrefix("fd00::/8"),
			},
			"mixed_address_families": {
				assignedIP:    netip.MustParseAddr("10.8.0.2"),
				subnet:        netip.MustParsePrefix("fd00::/8"),
				expectedError: "source and destination address families do not match",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.expectedError != "" {
					err := firewall.AcceptOutputFromIPToSubnet(t.Context(), testCase.intf,
						testCase.assignedIP, testCase.subnet, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				table, _, outputChain := expectNewGluetunTable(mockConn)

				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedOutputSubnetExprs(testCase.intf,
						testCase.assignedIP, testCase.subnet),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.AcceptOutputFromIPToSubnet(t.Context(), testCase.intf,
					testCase.assignedIP, testCase.subnet, false)

				assert.NoError(t, err)
				assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, _, outputChain := expectExistingGluetunTable(mockConn)

		assignedIP := netip.MustParseAddr("10.8.0.2")
		subnet := netip.MustParsePrefix("192.168.0.0/16")
		expectedExprs := expectedOutputSubnetExprs("tun0", assignedIP, subnet)
		trackedRule := &nftables.Rule{Table: table, Chain: outputChain, Exprs: expectedExprs}
		require.NoError(t, stampRule(trackedRule))
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: []*nftables.Rule{trackedRule},
		}

		kernelRule := &nftables.Rule{
			Table: table, Chain: outputChain, Handle: 42,
			Exprs: expectedExprs, UserData: trackedRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, outputChain).
			Return([]*nftables.Rule{kernelRule}, nil)
		mockConn.EXPECT().DelRule(kernelRule).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptOutputFromIPToSubnet(t.Context(), "tun0", assignedIP, subnet, true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}

func Test_Firewall_AcceptOutputThroughInterface(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			intf string
		}{
			"named_interface": {intf: "tun0"},
			"empty_interface": {},
			"all_interface":   {intf: "*"},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				table, _, outputChain := expectNewGluetunTable(mockConn)

				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedOutputIntfExprs(testCase.intf),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.AcceptOutputThroughInterface(t.Context(), testCase.intf, false)

				assert.NoError(t, err)
				assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, _, outputChain := expectExistingGluetunTable(mockConn)

		expectedExprs := expectedOutputIntfExprs("tun0")
		trackedRule := &nftables.Rule{Table: table, Chain: outputChain, Exprs: expectedExprs}
		require.NoError(t, stampRule(trackedRule))
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: []*nftables.Rule{trackedRule},
		}

		kernelRule := &nftables.Rule{
			Table: table, Chain: outputChain, Handle: 42,
			Exprs: expectedExprs, UserData: trackedRule.UserData,
		}
		mockConn.EXPECT().GetRules(table, outputChain).
			Return([]*nftables.Rule{kernelRule}, nil)
		mockConn.EXPECT().DelRule(kernelRule).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptOutputThroughInterface(t.Context(), "tun0", true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}
