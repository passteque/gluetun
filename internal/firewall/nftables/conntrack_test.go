//go:build linux

package nftables

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Firewall_AcceptEstablishedRelatedTraffic(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		configure func(t *testing.T) *MockConn
	}{
		"table_missing": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(table).Return(table)
				inputChain := newBaseChain(table, inputChainName, nftables.ChainHookInput, nil)
				mockConn.EXPECT().AddChain(inputChain).Return(inputChain)
				forwardChain := newBaseChain(table, forwardChainName, nftables.ChainHookForward, nil)
				mockConn.EXPECT().AddChain(forwardChain).Return(forwardChain)
				outputChain := newBaseChain(table, outputChainName, nftables.ChainHookOutput, nil)
				mockConn.EXPECT().AddChain(outputChain).Return(outputChain)
				inputRule := &nftables.Rule{
					Table: table,
					Chain: inputChain,
					Exprs: establishedRelatedExprs(),
				}
				require.NoError(t, stampRule(inputRule))
				mockConn.EXPECT().AddRule(inputRule).Return(inputRule)
				outputRule := &nftables.Rule{
					Table: table,
					Chain: outputChain,
					Exprs: establishedRelatedExprs(),
				}
				require.NoError(t, stampRule(outputRule))
				mockConn.EXPECT().AddRule(outputRule).Return(outputRule)
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
		},
		"table_present": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				chains := testBaseChains()
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(chains, nil)
				inputRule := &nftables.Rule{
					Table: tables[0],
					Chain: chains[0],
					Exprs: establishedRelatedExprs(),
				}
				require.NoError(t, stampRule(inputRule))
				mockConn.EXPECT().AddRule(inputRule).Return(inputRule)
				outputRule := &nftables.Rule{
					Table: tables[0],
					Chain: chains[2],
					Exprs: establishedRelatedExprs(),
				}
				require.NoError(t, stampRule(outputRule))
				mockConn.EXPECT().AddRule(outputRule).Return(outputRule)
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockConn := testCase.configure(t)
			firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			err := firewall.AcceptEstablishedRelatedTraffic(t.Context())

			assert.NoError(t, err)
		})
	}
}

// establishedRelatedExprs returns the expressions matching the nft CLI
// compilation of ct state established,related.
func establishedRelatedExprs() []expr.Any {
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask: []byte{
				byte(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				0x00, 0x00, 0x00,
			},
			Xor: []byte{0x00, 0x00, 0x00, 0x00},
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0x00, 0x00, 0x00, 0x00}},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}
