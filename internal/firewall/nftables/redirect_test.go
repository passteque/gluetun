//go:build linux

package nftables

import (
	"encoding/binary"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// expectedRedirectPrerouteExprs mirrors the production composition order for
// prerouting redirect rules.
func expectedRedirectPrerouteExprs(t *testing.T, intf string, protocol uint8,
	sourcePort, destinationPort uint16,
) []expr.Any {
	t.Helper()
	exprs := append(inputInterfaceExprs(intf), protocolExprs(protocol)...)
	exprs = append(exprs, destinationPortExprs(sourcePort)...)

	const register uint32 = 1
	immediateData := make([]byte, portLen)
	binary.BigEndian.PutUint16(immediateData, destinationPort)
	exprs = append(exprs,
		&expr.Immediate{Register: register, Data: immediateData},
		&expr.NAT{
			Type:        expr.NATTypeDestNAT,
			Family:      uint32(nftables.TableFamilyINet),
			RegProtoMin: register,
			RegProtoMax: register,
			Specified:   true,
		},
	)
	return exprs
}

// expectedRedirectInputExprs mirrors the production composition order for
// input chain rules accepting redirected traffic.
func expectedRedirectInputExprs(t *testing.T, intf string, protocol uint8,
	destinationPort uint16,
) []expr.Any {
	t.Helper()
	exprs := append(inputInterfaceExprs(intf), protocolExprs(protocol)...)
	exprs = append(exprs, destinationPortExprs(destinationPort)...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

func Test_Firewall_RedirectPort(t *testing.T) {
	t.Parallel()

	const (
		sourcePort      uint16 = 8080
		destinationPort uint16 = 80
	)

	t.Run("add", func(t *testing.T) {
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
				preroutingChain := newPreroutingChain(table)
				mockConn.EXPECT().AddChain(preroutingChain).Return(preroutingChain)

				var expectedRules []*nftables.Rule
				for _, protocol := range [2]uint8{protocolTCP, protocolUDP} {
					prerouteRule := &nftables.Rule{
						Table: table,
						Chain: preroutingChain,
						Exprs: expectedRedirectPrerouteExprs(t, testCase.intf, protocol,
							sourcePort, destinationPort),
					}
					require.NoError(t, stampRule(prerouteRule))
					mockConn.EXPECT().AddRule(prerouteRule).Return(prerouteRule)
					expectedRules = append(expectedRules, prerouteRule)

					inputRule := &nftables.Rule{
						Table: table,
						Chain: inputChain,
						Exprs: expectedRedirectInputExprs(t, testCase.intf, protocol, destinationPort),
					}
					require.NoError(t, stampRule(inputRule))
					mockConn.EXPECT().AddRule(inputRule).Return(inputRule)
					expectedRules = append(expectedRules, inputRule)
				}
				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.RedirectPort(t.Context(), testCase.intf,
					sourcePort, destinationPort, false)

				assert.NoError(t, err)
				assert.Equal(t, expectedRules, firewall.rules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)

		table, inputChain, _ := expectExistingGluetunTable(mockConn)
		preroutingChain := newPreroutingChain(table)
		// Called by getPreroutingChain, after the one of setupBaseChains.
		mockConn.EXPECT().ListChains().Return(
			[]*nftables.Chain{inputChain, preroutingChain}, nil)

		var trackedRules []*nftables.Rule
		var kernelRules []*nftables.Rule
		for _, protocol := range [2]uint8{protocolTCP, protocolUDP} {
			prerouteRule := &nftables.Rule{
				Table: table,
				Chain: preroutingChain,
				Exprs: expectedRedirectPrerouteExprs(t, "eth0", protocol, sourcePort, destinationPort),
			}
			require.NoError(t, stampRule(prerouteRule))
			trackedRules = append(trackedRules, prerouteRule)
			kernelPrerouteRule := &nftables.Rule{
				Table: table, Chain: preroutingChain, Handle: 1,
				Exprs: prerouteRule.Exprs, UserData: prerouteRule.UserData,
			}
			kernelRules = append(kernelRules, kernelPrerouteRule)

			inputRule := &nftables.Rule{
				Table: table,
				Chain: inputChain,
				Exprs: expectedRedirectInputExprs(t, "eth0", protocol, destinationPort),
			}
			require.NoError(t, stampRule(inputRule))
			trackedRules = append(trackedRules, inputRule)
			kernelInputRule := &nftables.Rule{
				Table: table, Chain: inputChain, Handle: 2,
				Exprs: inputRule.Exprs, UserData: inputRule.UserData,
			}
			kernelRules = append(kernelRules, kernelInputRule)
		}
		firewall := &Firewall{
			dial:  func() (conn, error) { return mockConn, nil },
			rules: trackedRules,
		}

		// Rules are deleted per protocol: prerouting rule then input rule,
		// each looked up in its own chain.
		mockConn.EXPECT().GetRules(table, preroutingChain).
			Return([]*nftables.Rule{kernelRules[0]}, nil)
		mockConn.EXPECT().DelRule(kernelRules[0]).Return(nil)
		mockConn.EXPECT().GetRules(table, inputChain).
			Return([]*nftables.Rule{kernelRules[1]}, nil)
		mockConn.EXPECT().DelRule(kernelRules[1]).Return(nil)
		mockConn.EXPECT().GetRules(table, preroutingChain).
			Return([]*nftables.Rule{kernelRules[2]}, nil)
		mockConn.EXPECT().DelRule(kernelRules[2]).Return(nil)
		mockConn.EXPECT().GetRules(table, inputChain).
			Return([]*nftables.Rule{kernelRules[3]}, nil)
		mockConn.EXPECT().DelRule(kernelRules[3]).Return(nil)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.RedirectPort(t.Context(), "eth0", sourcePort, destinationPort, true)

		assert.NoError(t, err)
		assert.Equal(t, []*nftables.Rule{}, firewall.rules)
	})
}
