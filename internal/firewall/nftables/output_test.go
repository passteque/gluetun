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

// mock setup helpers for the filter table.

func expectNewGluetunTable(mockConn *MockConn) {
	mockConn.EXPECT().ListTables().Return(nil, nil)
	mockConn.EXPECT().AddTable(gomock.Any()).DoAndReturn(func(table *nftables.Table) *nftables.Table {
		return table
	})
	mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(func(chain *nftables.Chain) *nftables.Chain {
		return chain
	}).Times(3)
}

func expectExistingGluetunTable(mockConn *MockConn) {
	tables := []*nftables.Table{
		{Family: nftables.TableFamilyINet, Name: gluetunTableName},
	}
	mockConn.EXPECT().ListTables().Return(tables, nil)
	mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
}

func Test_Firewall_AcceptIpv6MulticastOutput(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		intf string
	}{
		"named_interface": {intf: "eth0"},
		"empty_interface": {intf: ""},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			expectNewGluetunTable(mockConn)

			var addedRule *nftables.Rule
			mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(func(rule *nftables.Rule) *nftables.Rule {
				addedRule = rule
				return rule
			})
			mockConn.EXPECT().Flush().Return(nil)

			err := f.AcceptIpv6MulticastOutput(t.Context(), testCase.intf)

			assert.NoError(t, err)
			assert.NotNil(t, addedRule)
			expectedExprs := expectedMulticastExprs(testCase.intf)
			assert.Equal(t, expectedExprs, addedRule.Exprs)
			assert.Len(t, f.rules, 1)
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
			"no_interface":   {intf: ""},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				expectedExprs := expectedVPNExprs(t, testCase.intf, connection)

				expectNewGluetunTable(mockConn)
				var addedRule *nftables.Rule
				mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(func(rule *nftables.Rule) *nftables.Rule {
					addedRule = rule
					return rule
				})
				mockConn.EXPECT().Flush().Return(nil)

				err := f.AcceptOutputTrafficToVPN(t.Context(), testCase.intf, connection, false)

				assert.NoError(t, err)
				assert.NotNil(t, addedRule)
				assert.Equal(t, outputChainName, addedRule.Chain.Name)
				assert.Equal(t, expectedExprs, addedRule.Exprs)
				assert.Len(t, f.rules, 1)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		expectedExprs := expectedVPNExprs(t, "tun0", connection)

		f.rules = []*nftables.Rule{trackedOutputRule(t, expectedExprs)}
		expectExistingGluetunTable(mockConn)
		kernelRules := []*nftables.Rule{kernelRule(t, testTable(), outputChainName, 42, expectedExprs)}
		mockConn.EXPECT().GetRules(gomock.Any(), gomock.Any()).Return(kernelRules, nil)
		mockConn.EXPECT().DelRule(gomock.Any()).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := f.AcceptOutputTrafficToVPN(t.Context(), "tun0", connection, true)

		assert.NoError(t, err)
		assert.Empty(t, f.rules)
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
				protocol: "udp", intf: "",
				ip: netip.MustParseAddr("1.1.1.1"), port: 53,
			},
			"tcp_ipv6": {
				protocol: "tcp", intf: "",
				ip: netip.MustParseAddr("2001:4860:4860::8888"), port: 443,
			},
			"invalid_protocol": {
				protocol: "icmp", intf: "",
				ip: netip.MustParseAddr("8.8.8.8"), port: 443,
				expectedError: "unsupported protocol: icmp",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.expectedError != "" {
					err := f.AcceptOutput(t.Context(), testCase.protocol, testCase.intf,
						testCase.ip, testCase.port, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				expectedExprs := expectedOutputExprs(t, testCase.protocol, testCase.intf,
					testCase.ip, testCase.port)

				expectNewGluetunTable(mockConn)
				var addedRule *nftables.Rule
				mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(func(rule *nftables.Rule) *nftables.Rule {
					addedRule = rule
					return rule
				})
				mockConn.EXPECT().Flush().Return(nil)

				err := f.AcceptOutput(t.Context(), testCase.protocol, testCase.intf,
					testCase.ip, testCase.port, false)

				assert.NoError(t, err)
				assert.NotNil(t, addedRule)
				assert.Equal(t, outputChainName, addedRule.Chain.Name)
				assert.Equal(t, expectedExprs, addedRule.Exprs)
				assert.Len(t, f.rules, 1)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		expectedExprs := expectedOutputExprs(t, "tcp", "tun0",
			netip.MustParseAddr("8.8.8.8"), 443)

		f.rules = []*nftables.Rule{trackedOutputRule(t, expectedExprs)}
		expectExistingGluetunTable(mockConn)
		kernelRules := []*nftables.Rule{kernelRule(t, testTable(), outputChainName, 42, expectedExprs)}
		mockConn.EXPECT().GetRules(gomock.Any(), gomock.Any()).Return(kernelRules, nil)
		mockConn.EXPECT().DelRule(gomock.Any()).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := f.AcceptOutput(t.Context(), "tcp", "tun0",
			netip.MustParseAddr("8.8.8.8"), 443, true)

		assert.NoError(t, err)
		assert.Empty(t, f.rules)
	})
}

func Test_Firewall_AcceptOutputFromIPPortToIPPort(t *testing.T) {
	t.Parallel()

	source := netip.MustParseAddrPort("10.8.0.2:44444")
	destination := netip.MustParseAddrPort("10.8.0.1:51820")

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
				protocol: "udp", intf: "tun0", source: source, destination: destination,
			},
			"tcp_no_interface": {
				protocol: "tcp", intf: "", source: source, destination: destination,
			},
			"mixed_address_families": {
				protocol: "tcp", intf: "",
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
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.expectedError != "" {
					err := f.AcceptOutputFromIPPortToIPPort(t.Context(), testCase.protocol, testCase.intf,
						testCase.source, testCase.destination, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				expectedExprs := expectedOutputIPPortExprs(t, testCase.protocol, testCase.intf,
					testCase.source, testCase.destination)

				expectNewGluetunTable(mockConn)
				var addedRule *nftables.Rule
				mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(func(rule *nftables.Rule) *nftables.Rule {
					addedRule = rule
					return rule
				})
				mockConn.EXPECT().Flush().Return(nil)

				err := f.AcceptOutputFromIPPortToIPPort(t.Context(), testCase.protocol, testCase.intf,
					testCase.source, testCase.destination, false)

				assert.NoError(t, err)
				assert.NotNil(t, addedRule)
				assert.Equal(t, outputChainName, addedRule.Chain.Name)
				assert.Equal(t, expectedExprs, addedRule.Exprs)
				assert.Len(t, f.rules, 1)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		expectedExprs := expectedOutputIPPortExprs(t, "udp", "tun0", source, destination)

		f.rules = []*nftables.Rule{trackedOutputRule(t, expectedExprs)}
		expectExistingGluetunTable(mockConn)
		kernelRules := []*nftables.Rule{kernelRule(t, testTable(), outputChainName, 42, expectedExprs)}
		mockConn.EXPECT().GetRules(gomock.Any(), gomock.Any()).Return(kernelRules, nil)
		mockConn.EXPECT().DelRule(gomock.Any()).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := f.AcceptOutputFromIPPortToIPPort(t.Context(), "udp", "tun0", source, destination, true)

		assert.NoError(t, err)
		assert.Empty(t, f.rules)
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
				intf:       "",
				assignedIP: netip.MustParseAddr("fd00::2"),
				subnet:     netip.MustParsePrefix("fd00::/8"),
			},
			"mixed_address_families": {
				intf:          "",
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
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.expectedError != "" {
					err := f.AcceptOutputFromIPToSubnet(t.Context(), testCase.intf,
						testCase.assignedIP, testCase.subnet, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				expectedExprs := expectedOutputSubnetExprs(testCase.intf,
					testCase.assignedIP, testCase.subnet)

				expectNewGluetunTable(mockConn)
				var addedRule *nftables.Rule
				mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(func(rule *nftables.Rule) *nftables.Rule {
					addedRule = rule
					return rule
				})
				mockConn.EXPECT().Flush().Return(nil)

				err := f.AcceptOutputFromIPToSubnet(t.Context(), testCase.intf,
					testCase.assignedIP, testCase.subnet, false)

				assert.NoError(t, err)
				assert.NotNil(t, addedRule)
				assert.Equal(t, outputChainName, addedRule.Chain.Name)
				assert.Equal(t, expectedExprs, addedRule.Exprs)
				assert.Len(t, f.rules, 1)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		assignedIP := netip.MustParseAddr("10.8.0.2")
		subnet := netip.MustParsePrefix("192.168.0.0/16")
		expectedExprs := expectedOutputSubnetExprs("tun0", assignedIP, subnet)

		f.rules = []*nftables.Rule{trackedOutputRule(t, expectedExprs)}
		expectExistingGluetunTable(mockConn)
		kernelRules := []*nftables.Rule{kernelRule(t, testTable(), outputChainName, 42, expectedExprs)}
		mockConn.EXPECT().GetRules(gomock.Any(), gomock.Any()).Return(kernelRules, nil)
		mockConn.EXPECT().DelRule(gomock.Any()).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := f.AcceptOutputFromIPToSubnet(t.Context(), "tun0", assignedIP, subnet, true)

		assert.NoError(t, err)
		assert.Empty(t, f.rules)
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
			"empty_interface": {intf: ""},
			"all_interface":   {intf: "*"},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				expectedExprs := expectedOutputIntfExprs(testCase.intf)

				expectNewGluetunTable(mockConn)
				var addedRule *nftables.Rule
				mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(func(rule *nftables.Rule) *nftables.Rule {
					addedRule = rule
					return rule
				})
				mockConn.EXPECT().Flush().Return(nil)

				err := f.AcceptOutputThroughInterface(t.Context(), testCase.intf, false)

				assert.NoError(t, err)
				assert.NotNil(t, addedRule)
				assert.Equal(t, outputChainName, addedRule.Chain.Name)
				assert.Equal(t, expectedExprs, addedRule.Exprs)
				assert.Len(t, f.rules, 1)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		expectedExprs := expectedOutputIntfExprs("tun0")

		f.rules = []*nftables.Rule{trackedOutputRule(t, expectedExprs)}
		expectExistingGluetunTable(mockConn)
		kernelRules := []*nftables.Rule{kernelRule(t, testTable(), outputChainName, 42, expectedExprs)}
		mockConn.EXPECT().GetRules(gomock.Any(), gomock.Any()).Return(kernelRules, nil)
		mockConn.EXPECT().DelRule(gomock.Any()).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := f.AcceptOutputThroughInterface(t.Context(), "tun0", true)

		assert.NoError(t, err)
		assert.Empty(t, f.rules)
	})
}
