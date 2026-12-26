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
		"drop_mixed_case": {
			policy:   "DrOp",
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
		configure     func(mockConn *MockConn)
		expectedError string
	}{
		"accept_new": {
			policy: "accept",
			configure: func(mockConn *MockConn) {
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(gomock.Any()).DoAndReturn(
					func(table *nftables.Table) *nftables.Table { return table },
				)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
				mockConn.EXPECT().Flush().Return(nil)
			},
		},
		"drop_new": {
			policy: "drop",
			configure: func(mockConn *MockConn) {
				mockConn.EXPECT().ListTables().Return(nil, nil)
				mockConn.EXPECT().AddTable(gomock.Any()).DoAndReturn(
					func(table *nftables.Table) *nftables.Table { return table },
				)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
				mockConn.EXPECT().Flush().Return(nil)
			},
		},
		"accept_existing": {
			policy: "accept",
			configure: func(mockConn *MockConn) {
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
				mockConn.EXPECT().Flush().Return(nil)
			},
		},
		"drop_existing": {
			policy: "drop",
			configure: func(mockConn *MockConn) {
				tables := []*nftables.Table{
					{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
				mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
					func(chain *nftables.Chain) *nftables.Chain { return chain },
				).Times(3)
				mockConn.EXPECT().Flush().Return(nil)
			},
		},
		"unknown_policy": {
			policy:        "foo",
			expectedError: "unknown policy: foo",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}
			if testCase.configure != nil {
				testCase.configure(mockConn)
			}

			err := f.SetBaseChainsPolicy(t.Context(), testCase.policy)

			if testCase.expectedError != "" {
				assert.ErrorContains(t, err, testCase.expectedError)
				return
			}
			assert.NoError(t, err)
		})
	}
}
