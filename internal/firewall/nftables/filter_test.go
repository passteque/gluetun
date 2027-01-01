//go:build linux

package nftables

import (
	"testing"

	"github.com/google/nftables"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func testBaseChains() []*nftables.Chain {
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	return []*nftables.Chain{
		{
			Name: inputChainName, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter,
		},
		{
			Name: forwardChainName, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter,
		},
		{
			Name: outputChainName, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter,
		},
	}
}

func Test_setupBaseChains(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		policy    *nftables.ChainPolicy
		configure func(t *testing.T) *MockConn
	}{
		"table_and_chains_missing": {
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
				return mockConn
			},
		},
		"table_present_chains_missing": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(nil, nil)
				inputChain := newBaseChain(tables[0], inputChainName, nftables.ChainHookInput, nil)
				mockConn.EXPECT().AddChain(inputChain).Return(inputChain)
				forwardChain := newBaseChain(tables[0], forwardChainName, nftables.ChainHookForward, nil)
				mockConn.EXPECT().AddChain(forwardChain).Return(forwardChain)
				outputChain := newBaseChain(tables[0], outputChainName, nftables.ChainHookOutput, nil)
				mockConn.EXPECT().AddChain(outputChain).Return(outputChain)
				return mockConn
			},
		},
		"table_and_chains_present_no_policy": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
				return mockConn
			},
		},
		"table_and_chains_present_with_policy": {
			policy: new(nftables.ChainPolicyDrop),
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
				mockConn.EXPECT().AddChain(chains[0]).Return(chains[0])
				mockConn.EXPECT().AddChain(chains[1]).Return(chains[1])
				mockConn.EXPECT().AddChain(chains[2]).Return(chains[2])
				return mockConn
			},
		},
		"table_and_chains_missing_with_policy": {
			policy: new(nftables.ChainPolicyDrop),
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(table).Return(table)
				policy := new(nftables.ChainPolicyDrop)
				inputChain := newBaseChain(table, inputChainName, nftables.ChainHookInput, policy)
				mockConn.EXPECT().AddChain(inputChain).Return(inputChain)
				forwardChain := newBaseChain(table, forwardChainName, nftables.ChainHookForward, policy)
				mockConn.EXPECT().AddChain(forwardChain).Return(forwardChain)
				outputChain := newBaseChain(table, outputChainName, nftables.ChainHookOutput, policy)
				mockConn.EXPECT().AddChain(outputChain).Return(outputChain)
				return mockConn
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockConn := testCase.configure(t)

			resultTable, resultInputChain, resultForwardChain, resultOutputChain, err := setupBaseChains(
				mockConn, testCase.policy,
			)

			assert.NoError(t, err)

			assert.Equal(t, gluetunTableName, resultTable.Name)
			assert.Equal(t, nftables.TableFamilyINet, resultTable.Family)

			assertChain(t, resultInputChain, inputChainName, nftables.ChainHookInput, testCase.policy)
			assertChain(t, resultForwardChain, forwardChainName, nftables.ChainHookForward, testCase.policy)
			assertChain(t, resultOutputChain, outputChainName, nftables.ChainHookOutput, testCase.policy)
		})
	}
}

// newBaseChain returns a chain as [ensureChain] creates it, with the given
// name, hook and policy.
func newBaseChain(table *nftables.Table, name string,
	hooknum *nftables.ChainHook, policy *nftables.ChainPolicy,
) *nftables.Chain {
	return &nftables.Chain{
		Name:     name,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  hooknum,
		Priority: nftables.ChainPriorityFilter,
		Policy:   policy,
	}
}

func assertChain(t *testing.T, chain *nftables.Chain, name string,
	hook *nftables.ChainHook, policy *nftables.ChainPolicy,
) {
	t.Helper()
	assert.NotNil(t, chain)
	assert.Equal(t, name, chain.Name)
	assert.Equal(t, nftables.ChainTypeFilter, chain.Type)
	assert.Equal(t, hook, chain.Hooknum)
	assert.Equal(t, policy, chain.Policy)
}
