//go:build linux

package nftables

import (
	"errors"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_ruleUserData(t *testing.T) {
	t.Parallel()

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	inputChain := &nftables.Chain{Name: inputChainName, Table: table}

	userData, err := ruleUserData(table, inputChain,
		[]expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}})
	require.NoError(t, err)

	// The value must stay printable ASCII, so that the nft command line tool
	// leaves it alone rather than printing it as a rule comment, which would
	// break nft list ruleset and a nft save and restore cycle. See ruleUserData.
	assert.Regexp(t, `^gluetun:v1:[A-Za-z0-9+/]{11}$`, string(userData))

	testCases := map[string]struct {
		chain         *nftables.Chain
		exprs         []expr.Any
		expectedEqual bool
	}{
		"deterministic": {
			chain:         inputChain,
			exprs:         []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
			expectedEqual: true,
		},
		"chain_is_part_of_the_hash": {
			chain: &nftables.Chain{Name: outputChainName, Table: table},
			exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
		},
		"expressions_are_part_of_the_hash": {
			chain: inputChain,
			exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			other, err := ruleUserData(table, testCase.chain, testCase.exprs)
			require.NoError(t, err)

			if testCase.expectedEqual {
				assert.Equal(t, userData, other)
				return
			}
			assert.NotEqual(t, userData, other)
		})
	}
}

func Test_stampRule(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		userData []byte
		check    func(t *testing.T, rule *nftables.Rule)
	}{
		"sets_user_data": {
			check: func(t *testing.T, rule *nftables.Rule) {
				t.Helper()
				assert.Regexp(t, `^gluetun:v1:[A-Za-z0-9+/]{11}$`, string(rule.UserData))
			},
		},
		"already_stamped_is_left_as_is": {
			userData: []byte{1, 2, 3},
			check: func(t *testing.T, rule *nftables.Rule) {
				t.Helper()
				assert.Equal(t, []byte{1, 2, 3}, rule.UserData)
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rule := &nftables.Rule{
				Table:    &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				Chain:    &nftables.Chain{Name: inputChainName},
				Exprs:    []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
				UserData: testCase.userData,
			}

			err := stampRule(rule)

			require.NoError(t, err)
			testCase.check(t, rule)
		})
	}
}

func Test_Firewall_deleteRule(t *testing.T) {
	t.Parallel()

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	chain := &nftables.Chain{Name: inputChainName, Table: table}
	exprs := []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}

	rule := &nftables.Rule{Table: table, Chain: chain, Exprs: exprs}
	require.NoError(t, stampRule(rule))

	testCases := map[string]struct {
		tracked       []*nftables.Rule
		configure     func(t *testing.T) *MockConn
		expectedError string
	}{
		"rule_not_tracked": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				return NewMockConn(ctrl)
			},
			expectedError: "rule not found for removal",
		},
		"tracked_rule_found": {
			tracked: []*nftables.Rule{rule},
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				kernelRule := &nftables.Rule{Table: table, Chain: chain, Handle: 42, Exprs: exprs}
				require.NoError(t, stampRule(kernelRule))
				mockConn.EXPECT().GetRules(table, chain).
					Return([]*nftables.Rule{kernelRule}, nil)
				mockConn.EXPECT().DelRule(kernelRule).Return(nil)
				return mockConn
			},
		},
		"tracked_rule_found_among_others": {
			tracked: []*nftables.Rule{rule},
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				otherKernelRule := &nftables.Rule{
					Table: table, Chain: chain, Handle: 7,
					Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
				}
				require.NoError(t, stampRule(otherKernelRule))
				kernelRule := &nftables.Rule{Table: table, Chain: chain, Handle: 42, Exprs: exprs}
				require.NoError(t, stampRule(kernelRule))
				mockConn.EXPECT().GetRules(table, chain).
					Return([]*nftables.Rule{otherKernelRule, kernelRule}, nil)
				mockConn.EXPECT().DelRule(kernelRule).Return(nil)
				return mockConn
			},
		},
		"kernel_rule_without_user_data_is_ignored": {
			tracked: []*nftables.Rule{rule},
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				mockConn.EXPECT().GetRules(table, chain).
					Return([]*nftables.Rule{{Table: table, Chain: chain, Handle: 7, Exprs: exprs}}, nil)
				return mockConn
			},
			expectedError: "rule not found for removal",
		},
		"tracked_rule_not_in_kernel": {
			tracked: []*nftables.Rule{rule},
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				otherKernelRule := &nftables.Rule{
					Table: table, Chain: chain, Handle: 7,
					Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
				}
				require.NoError(t, stampRule(otherKernelRule))
				mockConn.EXPECT().GetRules(table, chain).
					Return([]*nftables.Rule{otherKernelRule}, nil)
				return mockConn
			},
			expectedError: "rule not found for removal",
		},
		"get_rules_error": {
			tracked: []*nftables.Rule{rule},
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				mockConn.EXPECT().GetRules(table, chain).
					Return(nil, errors.New("get rules failed"))
				return mockConn
			},
			expectedError: "fetching rules for deletion: get rules failed",
		},
		"del_rule_error": {
			tracked: []*nftables.Rule{rule},
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				kernelRule := &nftables.Rule{Table: table, Chain: chain, Handle: 42, Exprs: exprs}
				require.NoError(t, stampRule(kernelRule))
				mockConn.EXPECT().GetRules(table, chain).
					Return([]*nftables.Rule{kernelRule}, nil)
				mockConn.EXPECT().DelRule(kernelRule).Return(errors.New("del rule failed"))
				return mockConn
			},
			expectedError: "del rule failed",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			firewall := &Firewall{rules: testCase.tracked}
			mockConn := testCase.configure(t)

			err := firewall.deleteRule(mockConn, rule)

			if testCase.expectedError != "" {
				assert.ErrorContains(t, err, testCase.expectedError)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func Test_Firewall_trackedRuleIndex(t *testing.T) {
	t.Parallel()

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	inputChain := &nftables.Chain{Name: inputChainName, Table: table}
	outputChain := &nftables.Chain{Name: outputChainName, Table: table}
	exprs := []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}

	rule := &nftables.Rule{Table: table, Chain: inputChain, Exprs: exprs}
	require.NoError(t, stampRule(rule))
	otherRule := &nftables.Rule{
		Table: table, Chain: inputChain,
		Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
	}
	require.NoError(t, stampRule(otherRule))
	otherChainRule := &nftables.Rule{Table: table, Chain: outputChain, Exprs: exprs}
	require.NoError(t, stampRule(otherChainRule))
	unstampedRule := &nftables.Rule{Table: table, Chain: inputChain, Exprs: exprs}

	testCases := map[string]struct {
		rules    []*nftables.Rule
		lookup   *nftables.Rule
		expected int
	}{
		"empty": {
			rules:    nil,
			lookup:   rule,
			expected: -1,
		},
		"not_found": {
			rules:    []*nftables.Rule{otherRule},
			lookup:   rule,
			expected: -1,
		},
		"found_first": {
			rules:    []*nftables.Rule{rule, otherRule},
			lookup:   rule,
			expected: 0,
		},
		"found_last": {
			rules:    []*nftables.Rule{otherRule, rule},
			lookup:   rule,
			expected: 1,
		},
		"same expressions in another chain": {
			rules:    []*nftables.Rule{otherChainRule},
			lookup:   rule,
			expected: -1,
		},
		"unstamped rule is never tracked": {
			rules:    []*nftables.Rule{rule},
			lookup:   unstampedRule,
			expected: -1,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			firewall := &Firewall{rules: testCase.rules}

			assert.Equal(t, testCase.expected, firewall.trackedRuleIndex(testCase.lookup))
		})
	}
}

func Test_Firewall_removeTrackedRule(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		rules    []*nftables.Rule
		index    int
		expected []*nftables.Rule
	}{
		"first": {
			rules: []*nftables.Rule{
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}},
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}},
			},
			index: 0,
			expected: []*nftables.Rule{
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}},
			},
		},
		"last": {
			rules: []*nftables.Rule{
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}},
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}},
			},
			index: 1,
			expected: []*nftables.Rule{
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}},
			},
		},
		"only": {
			rules: []*nftables.Rule{
				{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}},
			},
			index:    0,
			expected: []*nftables.Rule{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			firewall := &Firewall{rules: testCase.rules}

			firewall.removeTrackedRule(testCase.index)

			assert.Equal(t, testCase.expected, firewall.rules)
		})
	}
}

func Test_Firewall_untrackRule(t *testing.T) {
	t.Parallel()

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	chain := &nftables.Chain{Name: inputChainName, Table: table}

	ruleA := &nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}}
	require.NoError(t, stampRule(ruleA))
	ruleB := &nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}}
	require.NoError(t, stampRule(ruleB))

	testCases := map[string]struct {
		rules    []*nftables.Rule
		lookup   *nftables.Rule
		expected []*nftables.Rule
	}{
		"tracked": {
			rules:    []*nftables.Rule{ruleA, ruleB},
			lookup:   ruleA,
			expected: []*nftables.Rule{ruleB},
		},
		"not_tracked": {
			rules:    []*nftables.Rule{ruleA},
			lookup:   ruleB,
			expected: []*nftables.Rule{ruleA},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			firewall := &Firewall{rules: testCase.rules}

			firewall.untrackRule(testCase.lookup)

			assert.Equal(t, testCase.expected, firewall.rules)
		})
	}
}

func Test_Firewall_addOrRemoveRule(t *testing.T) {
	t.Parallel()

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
	chain := &nftables.Chain{Name: inputChainName, Table: table}
	exprs := []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}

	rule := &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: exprs,
	}
	require.NoError(t, stampRule(rule))

	testCases := map[string]struct {
		tracked       []*nftables.Rule
		remove        bool
		configure     func(t *testing.T) *MockConn
		expectedError string
		expectedRules []*nftables.Rule
	}{
		"add_success": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				mockConn.EXPECT().AddRule(rule)
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
			expectedRules: []*nftables.Rule{rule},
		},
		"add_flush_error": {
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				mockConn.EXPECT().AddRule(rule)
				mockConn.EXPECT().Flush().Return(errors.New("flush failed"))
				return mockConn
			},
			expectedError: "flushing: flush failed",
		},
		"remove_success": {
			tracked: []*nftables.Rule{rule},
			remove:  true,
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				kernelRule := &nftables.Rule{Table: table, Chain: chain, Handle: 42, Exprs: exprs}
				require.NoError(t, stampRule(kernelRule))
				mockConn.EXPECT().GetRules(table, chain).
					Return([]*nftables.Rule{kernelRule}, nil)
				mockConn.EXPECT().DelRule(kernelRule).Return(nil)
				mockConn.EXPECT().Flush().Return(nil)
				return mockConn
			},
			expectedRules: []*nftables.Rule{},
		},
		"remove_not_tracked": {
			remove: true,
			configure: func(t *testing.T) *MockConn {
				t.Helper()
				ctrl := gomock.NewController(t)
				return NewMockConn(ctrl)
			},
			expectedError: "deleting rule: rule not found for removal",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			firewall := &Firewall{rules: testCase.tracked}
			mockConn := testCase.configure(t)

			err := firewall.addOrRemoveRule(mockConn, table, chain, exprs, testCase.remove)

			if testCase.expectedError != "" {
				assert.ErrorContains(t, err, testCase.expectedError)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.expectedRules, firewall.rules)
		})
	}
}
