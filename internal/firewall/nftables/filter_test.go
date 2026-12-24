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
		configure func(mockConn *MockConn)
	}{
		"table_and_chains_missing": {
			policy: nil,
			configure: func(mockConn *MockConn) {
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(gomock.Any()).DoAndReturn(
					func(table *nftables.Table) *nftables.Table { return table },
				)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
			},
		},
		"table_missing_chains_present_but_table_missing": {
			policy: nil,
			configure: func(mockConn *MockConn) {
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(gomock.Any()).DoAndReturn(
					func(table *nftables.Table) *nftables.Table { return table },
				)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
			},
		},
		"table_present_chains_missing": {
			policy: nil,
			configure: func(mockConn *MockConn) {
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(nil, nil)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
			},
		},
		"table_and_chains_present_no_policy": {
			policy: nil,
			configure: func(mockConn *MockConn) {
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
			},
		},
		"table_and_chains_present_with_policy": {
			policy: new(nftables.ChainPolicyDrop),
			configure: func(mockConn *MockConn) {
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
			},
		},
		"table_and_chains_missing_with_policy": {
			policy: new(nftables.ChainPolicyDrop),
			configure: func(mockConn *MockConn) {
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(gomock.Any()).DoAndReturn(
					func(table *nftables.Table) *nftables.Table { return table },
				)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			testCase.configure(mockConn)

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
