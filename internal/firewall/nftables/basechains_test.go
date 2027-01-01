//go:build linux

package nftables

import (
	"testing"

	"github.com/google/nftables"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_parseChainPolicy(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		policy        string
		expected      *nftables.ChainPolicy
		expectedError string
	}{
		"accept": {
			policy:   "accept",
			expected: new(nftables.ChainPolicyAccept),
		},
		"accept_upper": {
			policy:   "ACCEPT",
			expected: new(nftables.ChainPolicyAccept),
		},
		"drop": {
			policy:   "drop",
			expected: new(nftables.ChainPolicyDrop),
		},
		"unknown": {
			policy:        "foo",
			expectedError: "unknown policy: foo",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			chainPolicy, err := parseChainPolicy(testCase.policy)

			if testCase.expectedError != "" {
				assert.ErrorContains(t, err, testCase.expectedError)
				assert.Nil(t, chainPolicy)
				return
			}

			assert.NoError(t, err)
			require.NotNil(t, chainPolicy)
			assert.Equal(t, *testCase.expected, *chainPolicy)
		})
	}
}

func Test_Firewall_SetBaseChainsPolicy(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		policy        string
		configure     func(t *testing.T) *MockConn
		expectedError string
	}{
		"accept_new": {
			policy: "accept",
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
				policy := new(nftables.ChainPolicyAccept)
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(table).Return(table)
				inputChain := newBaseChain(table, inputChainName, nftables.ChainHookInput, policy)
				mockConn.EXPECT().AddChain(inputChain).Return(inputChain)
				forwardChain := newBaseChain(table, forwardChainName, nftables.ChainHookForward, policy)
				mockConn.EXPECT().AddChain(forwardChain).Return(forwardChain)
				outputChain := newBaseChain(table, outputChainName, nftables.ChainHookOutput, policy)
				mockConn.EXPECT().AddChain(outputChain).Return(outputChain)
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
		},
		"drop_new": {
			policy: "drop",
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
				policy := new(nftables.ChainPolicyDrop)
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(table).Return(table)
				inputChain := newBaseChain(table, inputChainName, nftables.ChainHookInput, policy)
				mockConn.EXPECT().AddChain(inputChain).Return(inputChain)
				forwardChain := newBaseChain(table, forwardChainName, nftables.ChainHookForward, policy)
				mockConn.EXPECT().AddChain(forwardChain).Return(forwardChain)
				outputChain := newBaseChain(table, outputChainName, nftables.ChainHookOutput, policy)
				mockConn.EXPECT().AddChain(outputChain).Return(outputChain)
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
		},
		"accept_existing": {
			policy: "accept",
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
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
		},
		"drop_existing": {
			policy: "drop",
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
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
		},
		"unknown_policy": {
			policy: "foo",
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				return NewMockConn(ctrl)
			},
			expectedError: "parsing chain policy: unknown policy: foo",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockConn := testCase.configure(t)
			firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			err := firewall.SetBaseChainsPolicy(t.Context(), testCase.policy)

			if testCase.expectedError != "" {
				assert.ErrorContains(t, err, testCase.expectedError)
				return
			}
			assert.NoError(t, err)
		})
	}
}
