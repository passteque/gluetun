//go:build linux

package nftables

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// expectedRSTExprs mirrors the production composition for
// TempDropOutputTCPRST, matching the nft CLI compilation of
// `ip saddr ... ip daddr ... tcp sport ... tcp dport ... tcp flags & rst == rst
// meta mark != <mark> drop`.
func expectedRSTExprs(src, dst netip.AddrPort, excludeMark int) []expr.Any {
	exprs := append(sourceIPExprs(src.Addr()), destinationIPExprs(dst.Addr())...)
	exprs = append(exprs, protocolExprs(protocolTCP)...)
	exprs = append(exprs, sourcePortExprs(src.Port())...)
	exprs = append(exprs, destinationPortExprs(dst.Port())...)

	const tcpFlagsOffset, tcpRSTFlag = 13, 0x04
	exprs = append(exprs,
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: tcpFlagsOffset, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{tcpRSTFlag}, Xor: []byte{0x00}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{tcpRSTFlag}},
	)

	markData := make([]byte, 4)
	binary.LittleEndian.PutUint32(markData, uint32(excludeMark)) //nolint:gosec // test uses a fixed in-range mark
	exprs = append(exprs,
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: markData},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
	return exprs
}

func Test_Firewall_TempDropOutputTCPRST(t *testing.T) {
	t.Parallel()

	const excludeMark = 0x1234
	src := netip.MustParseAddrPort("10.8.0.2:44444")
	dst := netip.MustParseAddrPort("10.8.0.1:51820")

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			excludeMark   int
			flushError    error
			expectedError string
		}{
			"success": {},
			"flush_error": {
				flushError:    errors.New("flush failed"),
				expectedError: "flushing: flush failed",
			},
			"exclude_mark_out_of_range": {
				excludeMark:   -1,
				expectedError: "exclude mark out of range: -1",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				if testCase.excludeMark != 0 {
					revert, err := firewall.TempDropOutputTCPRST(t.Context(), src, dst,
						testCase.excludeMark)
					assert.ErrorContains(t, err, testCase.expectedError)
					assert.Nil(t, revert)
					return
				}

				table, _, outputChain := expectNewGluetunTable(mockConn)

				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedRSTExprs(src, dst, excludeMark),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(testCase.flushError)

				revert, err := firewall.TempDropOutputTCPRST(t.Context(), src, dst, excludeMark)

				if testCase.expectedError != "" {
					assert.ErrorContains(t, err, testCase.expectedError)
					assert.Nil(t, revert)
					assert.Empty(t, firewall.rules)
					return
				}

				assert.NoError(t, err)
				assert.NotNil(t, revert)
				assert.Equal(t, []*nftables.Rule{expectedRule}, firewall.rules)
			})
		}
	})

	t.Run("revert", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			configure func(mockConn *MockConn, kernelRule *nftables.Rule)
			// revertTwice calls the revert function a second time, which must
			// fail since the rule is not tracked anymore.
			revertTwice   bool
			expectedError string
		}{
			"success": {
				configure: func(mockConn *MockConn, kernelRule *nftables.Rule) {
					mockConn.EXPECT().DelRule(kernelRule).Return(nil)
					mockConn.EXPECT().Flush().Return(nil)
				},
			},
			"del_rule_error": {
				configure: func(mockConn *MockConn, kernelRule *nftables.Rule) {
					mockConn.EXPECT().DelRule(kernelRule).Return(errors.New("del failed"))
				},
				expectedError: "deleting rule: del failed",
			},
			"flush_error": {
				configure: func(mockConn *MockConn, kernelRule *nftables.Rule) {
					mockConn.EXPECT().DelRule(kernelRule).Return(nil)
					mockConn.EXPECT().Flush().Return(errors.New("flush failed"))
				},
				expectedError: "flushing: flush failed",
			},
			"revert_twice_second_fails": {
				configure: func(mockConn *MockConn, kernelRule *nftables.Rule) {
					mockConn.EXPECT().DelRule(kernelRule).Return(nil)
					mockConn.EXPECT().Flush().Return(nil)
				},
				revertTwice:   true,
				expectedError: "deleting rule: rule not found for removal",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				// Add phase: create the filter table and the RST rule.
				table, _, outputChain := expectNewGluetunTable(mockConn)
				expectedRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: expectedRSTExprs(src, dst, excludeMark),
				}
				require.NoError(t, stampRule(expectedRule))
				mockConn.EXPECT().AddRule(expectedRule).Return(expectedRule)
				mockConn.EXPECT().Flush().Return(nil)

				revert, err := firewall.TempDropOutputTCPRST(t.Context(), src, dst, excludeMark)
				require.NoError(t, err)
				require.NotNil(t, revert)

				// Revert phase: delete the rule as the kernel returns it.
				kernelRule := &nftables.Rule{
					Table: table, Chain: outputChain, Handle: 42,
					Exprs: expectedRule.Exprs, UserData: expectedRule.UserData,
				}
				mockConn.EXPECT().GetRules(table, outputChain).
					Return([]*nftables.Rule{kernelRule}, nil)
				testCase.configure(mockConn, kernelRule)

				revertErr := revert(t.Context())

				if testCase.revertTwice {
					// The first revert succeeded; the second must fail (untracked).
					assert.NoError(t, revertErr)
					revertErr = revert(t.Context())
				}

				if testCase.expectedError != "" {
					assert.ErrorContains(t, revertErr, testCase.expectedError)
					return
				}
				assert.NoError(t, revertErr)
				assert.Equal(t, []*nftables.Rule{}, firewall.rules)
			})
		}
	})
}
