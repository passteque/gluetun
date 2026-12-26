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

func testAcceptExprs() []expr.Any {
	return []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}
}

func testTable() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
}

func testChain(t *testing.T, name string) *nftables.Chain {
	t.Helper()
	return &nftables.Chain{Name: name, Table: testTable()}
}

// stamp is used by the tests to build rules the way the production code does,
// so they can be matched by user data.
func stamp(t *testing.T, rule *nftables.Rule) *nftables.Rule {
	t.Helper()
	require.NoError(t, stampRule(rule))
	return rule
}

// trackedInputRule returns a rule of the input chain, tracked the way
// [Firewall.addOrRemoveRule] does, used by the removal tests.
func trackedInputRule(t *testing.T, exprs []expr.Any) *nftables.Rule {
	t.Helper()
	table := testTable()
	chain := &nftables.Chain{Name: inputChainName, Table: table}
	return stamp(t, &nftables.Rule{Table: table, Chain: chain, Exprs: exprs})
}

// trackedOutputRule returns a rule of the output chain, tracked the way
// [Firewall.addOrRemoveRule] does, used by the removal tests.
func trackedOutputRule(t *testing.T, exprs []expr.Any) *nftables.Rule {
	t.Helper()
	table := testTable()
	chain := &nftables.Chain{Name: outputChainName, Table: table}
	return stamp(t, &nftables.Rule{Table: table, Chain: chain, Exprs: exprs})
}

// kernelRule returns a rule as returned by the kernel when dumping a chain,
// meaning it has a handle and the user data computed by [stampRule].
func kernelRule(t *testing.T, table *nftables.Table, chainName string, handle uint64,
	exprs []expr.Any,
) *nftables.Rule {
	t.Helper()
	chain := &nftables.Chain{Name: chainName, Table: table}
	return stamp(t, &nftables.Rule{Table: table, Chain: chain, Handle: handle, Exprs: exprs})
}

func Test_ruleUserData(t *testing.T) {
	t.Parallel()

	table := testTable()
	inputChain := testChain(t, inputChainName)
	outputChain := testChain(t, outputChainName)
	exprs := testAcceptExprs()

	userData, err := ruleUserData(table, inputChain, exprs)
	require.NoError(t, err)
	assert.Len(t, userData, 27)

	// The value must stay printable ASCII, so that the nft command line tool
	// leaves it alone rather than printing it as a rule comment, which would
	// break nft list ruleset and a nft save and restore cycle. See ruleUserData.
	assert.Regexp(t, `^gluetun:v1:[0-9a-f]{16}$`, string(userData))

	t.Run("deterministic", func(t *testing.T) {
		t.Parallel()

		other, err := ruleUserData(table, inputChain, testAcceptExprs())
		require.NoError(t, err)
		assert.Equal(t, userData, other)
	})

	t.Run("chain_is_part_of_the_hash", func(t *testing.T) {
		t.Parallel()

		other, err := ruleUserData(table, outputChain, exprs)
		require.NoError(t, err)
		assert.NotEqual(t, userData, other)
	})

	t.Run("expressions_are_part_of_the_hash", func(t *testing.T) {
		t.Parallel()

		other, err := ruleUserData(table, inputChain,
			[]expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}})
		require.NoError(t, err)
		assert.NotEqual(t, userData, other)
	})
}

func Test_stampRule(t *testing.T) {
	t.Parallel()

	t.Run("sets_user_data", func(t *testing.T) {
		t.Parallel()

		rule := &nftables.Rule{
			Table: testTable(), Chain: testChain(t, inputChainName),
			Exprs: testAcceptExprs(),
		}
		require.NoError(t, stampRule(rule))
		assert.Len(t, rule.UserData, 27)
	})

	t.Run("already_stamped_is_left_as_is", func(t *testing.T) {
		t.Parallel()

		rule := &nftables.Rule{
			Table: testTable(), Chain: testChain(t, inputChainName),
			Exprs: testAcceptExprs(), UserData: []byte{1, 2, 3},
		}
		require.NoError(t, stampRule(rule))
		assert.Equal(t, []byte{1, 2, 3}, rule.UserData)
	})
}

func Test_Firewall_deleteRule(t *testing.T) {
	t.Parallel()

	table := testTable()
	chain := testChain(t, inputChainName)
	exprs := testAcceptExprs()
	rule := stamp(t, &nftables.Rule{Table: table, Chain: chain, Exprs: exprs})
	otherExprs := []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}

	testCases := map[string]struct {
		tracked       []*nftables.Rule
		kernelRules   []*nftables.Rule
		getRulesError error
		delRuleError  error
		expectedError string
		expectDel     bool
	}{
		"rule_not_tracked": {
			tracked:       nil,
			expectedError: "rule not found for removal",
		},
		"tracked_rule_found": {
			tracked:     []*nftables.Rule{rule},
			kernelRules: []*nftables.Rule{kernelRule(t, table, inputChainName, 42, exprs)},
			expectDel:   true,
		},
		"tracked_rule_found_among_others": {
			tracked: []*nftables.Rule{rule},
			kernelRules: []*nftables.Rule{
				kernelRule(t, table, inputChainName, 7, otherExprs),
				kernelRule(t, table, inputChainName, 42, exprs),
			},
			expectDel: true,
		},
		"kernel_rule_without_user_data_is_ignored": {
			tracked:       []*nftables.Rule{rule},
			kernelRules:   []*nftables.Rule{{Table: table, Chain: chain, Handle: 7, Exprs: exprs}},
			expectedError: "rule not found for removal",
		},
		"tracked_rule_not_in_kernel": {
			tracked:       []*nftables.Rule{rule},
			kernelRules:   []*nftables.Rule{kernelRule(t, table, inputChainName, 7, otherExprs)},
			expectedError: "rule not found for removal",
		},
		"get_rules_error": {
			tracked:       []*nftables.Rule{rule},
			getRulesError: errors.New("get rules failed"),
			expectedError: "fetching rules for deletion: get rules failed",
		},
		"del_rule_error": {
			tracked:       []*nftables.Rule{rule},
			kernelRules:   []*nftables.Rule{kernelRule(t, table, inputChainName, 42, exprs)},
			delRuleError:  errors.New("del rule failed"),
			expectedError: "del rule failed",
			expectDel:     true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			f := &Firewall{rules: testCase.tracked}

			if testCase.tracked != nil {
				mockConn.EXPECT().GetRules(table, chain).Return(testCase.kernelRules, testCase.getRulesError)
				if testCase.expectDel {
					mockConn.EXPECT().DelRule(gomock.Any()).DoAndReturn(
						func(existing *nftables.Rule) error {
							assert.Equal(t, uint64(42), existing.Handle)
							return testCase.delRuleError
						},
					)
				}
			}

			err := f.deleteRule(mockConn, rule)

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

	table := testTable()
	inputChain := testChain(t, inputChainName)
	outputChain := testChain(t, outputChainName)
	exprs := testAcceptExprs()
	rule := stamp(t, &nftables.Rule{Table: table, Chain: inputChain, Exprs: exprs})
	otherRule := stamp(t, &nftables.Rule{
		Table: table, Chain: inputChain,
		Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
	})
	otherChainRule := stamp(t, &nftables.Rule{Table: table, Chain: outputChain, Exprs: exprs})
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

			f := &Firewall{rules: testCase.rules}
			assert.Equal(t, testCase.expected, f.trackedRuleIndex(testCase.lookup))
		})
	}
}

func Test_Firewall_removeTrackedRule(t *testing.T) {
	t.Parallel()

	exprsA := testAcceptExprs()
	exprsB := []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}
	ruleA := &nftables.Rule{Exprs: exprsA}
	ruleB := &nftables.Rule{Exprs: exprsB}

	testCases := map[string]struct {
		rules    []*nftables.Rule
		index    int
		expected []*nftables.Rule
	}{
		"first": {
			rules:    []*nftables.Rule{ruleA, ruleB},
			index:    0,
			expected: []*nftables.Rule{ruleB},
		},
		"last": {
			rules:    []*nftables.Rule{ruleA, ruleB},
			index:    1,
			expected: []*nftables.Rule{ruleA},
		},
		"only": {
			rules:    []*nftables.Rule{ruleA},
			index:    0,
			expected: []*nftables.Rule{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := &Firewall{rules: testCase.rules}
			f.removeTrackedRule(testCase.index)
			assert.Equal(t, testCase.expected, f.rules)
		})
	}
}

func Test_Firewall_untrackRule(t *testing.T) {
	t.Parallel()

	table := testTable()
	inputChain := testChain(t, inputChainName)
	exprsA := testAcceptExprs()
	exprsB := []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}
	ruleA := stamp(t, &nftables.Rule{Table: table, Chain: inputChain, Exprs: exprsA})
	ruleB := stamp(t, &nftables.Rule{Table: table, Chain: inputChain, Exprs: exprsB})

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

			f := &Firewall{rules: testCase.rules}
			f.untrackRule(testCase.lookup)
			assert.Equal(t, testCase.expected, f.rules)
		})
	}
}

func Test_Firewall_addOrRemoveRule(t *testing.T) {
	t.Parallel()

	table := testTable()
	chain := testChain(t, inputChainName)
	exprs := testAcceptExprs()

	testCases := map[string]struct {
		tracked       []*nftables.Rule
		remove        bool
		kernelRules   []*nftables.Rule
		flushError    error
		expectedError string
		expectedRules []*nftables.Rule
	}{
		"add_success": {
			remove:        false,
			expectedRules: []*nftables.Rule{stamp(t, &nftables.Rule{Table: table, Chain: chain, Exprs: exprs})},
		},
		"add_flush_error": {
			remove:        false,
			flushError:    errors.New("flush failed"),
			expectedError: "flushing: flush failed",
		},
		"remove_success": {
			tracked:       []*nftables.Rule{stamp(t, &nftables.Rule{Table: table, Chain: chain, Exprs: exprs})},
			remove:        true,
			kernelRules:   []*nftables.Rule{kernelRule(t, table, inputChainName, 42, exprs)},
			expectedRules: []*nftables.Rule{},
		},
		"remove_not_tracked": {
			remove:        true,
			expectedError: "deleting rule: rule not found for removal",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			f := &Firewall{rules: testCase.tracked}
			rule := stamp(t, &nftables.Rule{Table: table, Chain: chain, Exprs: exprs})

			if !testCase.remove {
				mockConn.EXPECT().AddRule(rule)
				mockConn.EXPECT().Flush().Return(testCase.flushError)
			} else {
				if len(testCase.tracked) > 0 {
					mockConn.EXPECT().GetRules(table, chain).Return(testCase.kernelRules, nil)
				}
				if testCase.expectedError == "" {
					mockConn.EXPECT().DelRule(gomock.Any())
					mockConn.EXPECT().Flush().Return(nil)
				}
			}

			err := f.addOrRemoveRule(mockConn, table, chain, exprs, testCase.remove)

			if testCase.expectedError != "" {
				assert.ErrorContains(t, err, testCase.expectedError)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.expectedRules, f.rules)
		})
	}
}
