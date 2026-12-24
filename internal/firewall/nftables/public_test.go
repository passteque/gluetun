//go:build linux

package nftables

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/sys/unix"
)

// publicOnlyExcludedSubnets returns the private and special use subnets which
// must never be filtered, written down rather than read from the production
// code, to verify the rules of the public only chain really carry them.
func publicOnlyExcludedSubnets(isIPv4 bool) []netip.Prefix {
	if isIPv4 {
		return []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("127.0.0.0/8"),
		}
	}

	return []netip.Prefix{
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("::1/128"),
	}
}

func Test_Firewall_AcceptOutputPublicOnlyNewTraffic(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			tables        []*nftables.Table
			chains        []*nftables.Chain
			flushErr      error
			localPrefixes []netip.Prefix
			wantErr       error
		}{
			"table_not_found": {
				tables:  nil,
				wantErr: errGluetunTableNotFound,
			},
			"chain_created": {
				tables: []*nftables.Table{testTable()},
				chains: testBaseChains(),
			},
			"local_prefixes_are_added_to_the_private_subnets": {
				tables:        []*nftables.Table{testTable()},
				chains:        testBaseChains(),
				localPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
			},
			"flush_fails": {
				tables:   []*nftables.Table{testTable()},
				chains:   testBaseChains(),
				flushErr: errors.New("boom"),
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				mockConn.EXPECT().ListTables().Return(testCase.tables, nil)

				var addedChain *nftables.Chain
				var addedRules []*nftables.Rule
				if len(testCase.tables) > 0 {
					mockConn.EXPECT().ListChains().Return(testCase.chains, nil)
					mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
						func(chain *nftables.Chain) *nftables.Chain {
							addedChain = chain
							return chain
						})
					// Two rules per address family, the first one marks the new
					// connections and the second one drops the unmarked ones.
					mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(
						func(rule *nftables.Rule) *nftables.Rule {
							addedRules = append(addedRules, rule)
							return rule
						}).Times(4)
				}
				mockConn.EXPECT().Flush().Return(testCase.flushErr).Times(min(len(testCase.tables), 1))

				err := f.AcceptOutputPublicOnlyNewTraffic(t.Context(), testCase.localPrefixes)

				if testCase.wantErr != nil {
					assert.ErrorIs(t, err, testCase.wantErr)
					return
				}
				if testCase.flushErr != nil {
					assert.ErrorContains(t, err, "flushing")
					return
				}
				require.NoError(t, err)
				if len(testCase.tables) == 0 {
					return
				}

				assertPublicOnlyChain(t, addedChain, addedRules, testCase.localPrefixes)
			})
		}
	})

	t.Run("remove_existing_chain", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		// The chain already exists, so it is deleted and recreated with the
		// rules which kill the connections established before it.
		existingChain := testPublicOnlyChain()
		chains := append(testBaseChains(), existingChain)
		mockConn.EXPECT().ListTables().Return([]*nftables.Table{testTable()}, nil)
		mockConn.EXPECT().ListChains().Return(chains, nil)
		var deletedChain *nftables.Chain
		mockConn.EXPECT().DelChain(existingChain).Do(func(toDelete *nftables.Chain) {
			deletedChain = toDelete
		})
		var addedChain *nftables.Chain
		mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
			func(chain *nftables.Chain) *nftables.Chain {
				addedChain = chain
				return chain
			})
		var addedRules []*nftables.Rule
		mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(
			func(rule *nftables.Rule) *nftables.Rule {
				addedRules = append(addedRules, rule)
				return rule
			}).Times(4)
		mockConn.EXPECT().Flush().Return(nil)

		err := f.AcceptOutputPublicOnlyNewTraffic(t.Context(), nil)

		require.NoError(t, err)
		require.NotNil(t, deletedChain)
		assert.Equal(t, existingChain.Name, deletedChain.Name)
		assert.Equal(t, addedChain.Table, deletedChain.Table,
			"the replaced chain should belong to the backend-owned table")
		assertPublicOnlyChain(t, addedChain, addedRules, nil)
	})
}

// assertPublicOnlyChain verifies the chain created to filter the new traffic to
// public destinations, and the four rules it holds: two per address family, the
// first one marking the new connections and the second one dropping the
// unmarked ones.
func assertPublicOnlyChain(t *testing.T, addedChain *nftables.Chain,
	addedRules []*nftables.Rule, localPrefixes []netip.Prefix,
) {
	t.Helper()

	assert.Equal(t, publicOnlyChainName, addedChain.Name)
	assert.Equal(t, nftables.ChainTypeFilter, addedChain.Type)
	assert.Equal(t, nftables.ChainHookOutput, addedChain.Hooknum)
	require.NotNil(t, addedChain.Priority)
	assert.Equal(t, nftables.ChainPriority(publicOnlyChainPriority), *addedChain.Priority)
	assert.NotNil(t, addedChain.Policy)
	assert.Equal(t, nftables.ChainPolicyAccept, *addedChain.Policy)
	require.NotNil(t, addedChain.Table)
	assert.Equal(t, gluetunTableName, addedChain.Table.Name)

	require.Len(t, addedRules, 4)
	ipv4MarkRule, ipv4DropRule := addedRules[0], addedRules[1]
	ipv6MarkRule, ipv6DropRule := addedRules[2], addedRules[3]
	for _, rule := range []*nftables.Rule{ipv4MarkRule, ipv4DropRule, ipv6MarkRule, ipv6DropRule} {
		assert.Equal(t, addedChain, rule.Chain)
		assert.Equal(t, addedChain.Table, rule.Table)
		assert.Contains(t, string(rule.UserData), ruleStampPrefix)
	}

	assert.True(t, isMarked(ipv4MarkRule.Exprs, protocolNumberIPv4), "ipv4 mark rule")
	assert.False(t, isMarked(ipv4DropRule.Exprs, protocolNumberIPv4), "ipv4 drop rule")
	assert.True(t, isMarked(ipv6MarkRule.Exprs, protocolNumberIPv6), "ipv6 mark rule")
	assert.True(t, hasDropVerdict(ipv4DropRule.Exprs), "ipv4 drop rule")
	assert.True(t, hasDropVerdict(ipv6DropRule.Exprs), "ipv6 drop rule")
	assert.False(t, hasDropVerdict(ipv4MarkRule.Exprs), "mark rule is not terminal")
	assert.False(t, hasDropVerdict(ipv6MarkRule.Exprs), "mark rule is not terminal")
	assert.False(t, hasAcceptVerdict(ipv4MarkRule.Exprs), "nothing is accepted")
	assert.False(t, hasAcceptVerdict(ipv4DropRule.Exprs), "nothing is accepted")

	// The conntrack state compared by each rule is what makes the chain kill the
	// connections which existed before it: the first rule marks the new
	// connections, and the second one drops the established or related ones which
	// carry no mark.
	const (
		newState                = expr.CtStateBitNEW
		establishedRelatedState = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	)
	assert.Equal(t, newState, conntrackStateMask(t, ipv4MarkRule), "ipv4 mark rule")
	assert.Equal(t, newState, conntrackStateMask(t, ipv6MarkRule), "ipv6 mark rule")
	assert.Equal(t, establishedRelatedState, conntrackStateMask(t, ipv4DropRule), "ipv4 drop rule")
	assert.Equal(t, establishedRelatedState, conntrackStateMask(t, ipv6DropRule), "ipv6 drop rule")

	// Both rules only match the public destinations, so a local network is never
	// filtered, like with the iptables backend which returns early for it. The
	// local prefixes given by the caller extend the list.
	for _, isIPv4 := range []bool{true, false} {
		familyRules := []*nftables.Rule{ipv4MarkRule, ipv4DropRule}
		if !isIPv4 {
			familyRules = []*nftables.Rule{ipv6MarkRule, ipv6DropRule}
		}
		expectedSubnets := slices.Concat(publicOnlyExcludedSubnets(isIPv4),
			prefixesOfFamily(localPrefixes, isIPv4))
		for _, rule := range familyRules {
			assert.Subset(t, comparedSubnets(rule), expectedSubnets)
		}
	}
}

func Test_Firewall_RejectOutputPublicTraffic(t *testing.T) {
	t.Parallel()

	t.Run("create", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			tables  []*nftables.Table
			chains  []*nftables.Chain
			wantErr string
		}{
			"table_not_found": {
				tables:  nil,
				wantErr: "backend-owned nftables table not found",
			},
			"chain_created": {
				tables: []*nftables.Table{testTable()},
				chains: testBaseChains(),
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				mockConn.EXPECT().ListTables().Return(testCase.tables, nil)

				var addedRules []*nftables.Rule
				if len(testCase.tables) > 0 {
					mockConn.EXPECT().ListChains().Return(testCase.chains, nil)
					mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
						func(chain *nftables.Chain) *nftables.Chain { return chain })
					// One rule per address family.
					mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(
						func(rule *nftables.Rule) *nftables.Rule {
							addedRules = append(addedRules, rule)
							return rule
						}).Times(2)
					mockConn.EXPECT().Flush().Return(nil)
				}

				err := f.RejectOutputPublicTraffic(t.Context(), nil, false)

				if testCase.wantErr != "" {
					assert.ErrorContains(t, err, testCase.wantErr)
					return
				}
				require.NoError(t, err)
				assertPublicOnlyRejectRules(t, addedRules)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			tables      []*nftables.Table
			chains      []*nftables.Chain
			wantDeleted bool
		}{
			"missing_table": {
				tables: nil,
			},
			"missing_chain": {
				tables: []*nftables.Table{testTable()},
				chains: testBaseChains(),
			},
			"existing_chain": {
				tables:      []*nftables.Table{testTable()},
				chains:      append(testBaseChains(), testPublicOnlyChain()),
				wantDeleted: true,
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				deleted := false
				mockConn.EXPECT().ListTables().Return(testCase.tables, nil)
				if len(testCase.tables) > 0 {
					mockConn.EXPECT().ListChains().Return(testCase.chains, nil)
					for _, chain := range testCase.chains {
						if chain.Name != publicOnlyChainName {
							continue
						}
						deleted = true
						mockConn.EXPECT().DelChain(chain)
						mockConn.EXPECT().Flush().Return(nil)
					}
				}

				err := f.RejectOutputPublicTraffic(t.Context(), nil, true)

				assert.NoError(t, err)
				assert.Equal(t, testCase.wantDeleted, deleted)
			})
		}
	})
}

// assertPublicOnlyRejectRules asserts that each added rule rejects, with an
// ICMPX port unreachable, only the established and related connections to
// public destinations, the first rule guarding IPv4 and the second IPv6.
func assertPublicOnlyRejectRules(t *testing.T, addedRules []*nftables.Rule) {
	t.Helper()

	require.Len(t, addedRules, 2)
	const establishedRelatedState = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	for _, rule := range addedRules {
		rejectExpr, ok := rule.Exprs[len(rule.Exprs)-1].(*expr.Reject)
		require.True(t, ok, "last expression should be a reject")
		assert.Equal(t, uint32(unix.NFT_REJECT_ICMPX_UNREACH), rejectExpr.Type)
		assert.Equal(t, uint8(unix.NFT_REJECT_ICMPX_PORT_UNREACH), rejectExpr.Code)
		assert.Equal(t, establishedRelatedState, conntrackStateMask(t, rule),
			"only the connections which existed before the chain are rejected")
		guardedIPv4 := firstGuardedNFproto(t, rule.Exprs) == protocolNumberIPv4
		assert.Subset(t, comparedSubnets(rule), publicOnlyExcludedSubnets(guardedIPv4),
			"only the public destinations are rejected")
	}
	assert.Equal(t, uint8(protocolNumberIPv4), firstGuardedNFproto(t, addedRules[0].Exprs))
	assert.Equal(t, uint8(protocolNumberIPv6), firstGuardedNFproto(t, addedRules[1].Exprs))
}

func Test_Firewall_DropOutputPublicTraffic(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockConn := NewMockConn(ctrl)
	f := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

	mockConn.EXPECT().ListTables().Return([]*nftables.Table{testTable()}, nil)
	mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
	mockConn.EXPECT().AddChain(gomock.Any()).DoAndReturn(
		func(chain *nftables.Chain) *nftables.Chain { return chain })
	var addedRules []*nftables.Rule
	mockConn.EXPECT().AddRule(gomock.Any()).DoAndReturn(
		func(rule *nftables.Rule) *nftables.Rule {
			addedRules = append(addedRules, rule)
			return rule
		}).Times(2)
	mockConn.EXPECT().Flush().Return(nil)

	err := f.DropOutputPublicTraffic(t.Context(), nil, false)

	require.NoError(t, err)
	require.Len(t, addedRules, 2)
	const establishedRelatedState = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	for _, rule := range addedRules {
		verdict, ok := rule.Exprs[len(rule.Exprs)-1].(*expr.Verdict)
		require.True(t, ok, "last expression should be a verdict")
		assert.Equal(t, expr.VerdictDrop, verdict.Kind)
		assert.Equal(t, establishedRelatedState, conntrackStateMask(t, rule),
			"only the connections which existed before the chain are dropped")
	}
	assert.Equal(t, uint8(protocolNumberIPv4), firstGuardedNFproto(t, addedRules[0].Exprs))
	assert.Equal(t, uint8(protocolNumberIPv6), firstGuardedNFproto(t, addedRules[1].Exprs))
	assert.Subset(t, comparedSubnets(addedRules[0]), publicOnlyExcludedSubnets(true),
		"only the public destinations are dropped")
	assert.Subset(t, comparedSubnets(addedRules[1]), publicOnlyExcludedSubnets(false),
		"only the public destinations are dropped")
}

func Test_makePublicOnlyRuleExprs(t *testing.T) {
	t.Parallel()

	const (
		ipv4DefaultSubnets = 4
		ipv6DefaultSubnets = 3
	)

	testCases := map[string]struct {
		action    publicOnlyAction
		wantRules int
	}{
		// Two rules per address family for the mark action, since the second one
		// drops the unmarked connections.
		"mark":   {action: publicOnlyActionMark, wantRules: 4},
		"reject": {action: publicOnlyActionReject, wantRules: 2},
		"drop":   {action: publicOnlyActionDrop, wantRules: 2},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ruleExprs := makePublicOnlyRuleExprs(testCase.action, nil)

			require.Len(t, ruleExprs, testCase.wantRules)
		})
	}

	t.Run("local prefixes extend the first rule of each family", func(t *testing.T) {
		t.Parallel()

		without := makePublicOnlyRuleExprs(publicOnlyActionDrop, nil)
		with := makePublicOnlyRuleExprs(publicOnlyActionDrop, []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("fd00::/8"),
		})

		require.Len(t, with, 2)
		ipv4Comparisons := countCmpNotEquals(with[0]) - countCmpNotEquals(without[0])
		ipv6Comparisons := countCmpNotEquals(with[1]) - countCmpNotEquals(without[1])
		assert.Equal(t, 1, ipv4Comparisons)
		assert.Equal(t, 1, ipv6Comparisons)

		// The default private subnets of each family are still matched.
		const stateComparisons = 1
		assert.Equal(t, ipv4DefaultSubnets+1+stateComparisons, countCmpNotEquals(with[0]))
		assert.Equal(t, ipv6DefaultSubnets+1+stateComparisons, countCmpNotEquals(with[1]))
	})

	t.Run("duplicated local prefixes are ignored", func(t *testing.T) {
		t.Parallel()

		without := makePublicOnlyRuleExprs(publicOnlyActionDrop, nil)
		with := makePublicOnlyRuleExprs(publicOnlyActionDrop, []netip.Prefix{
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("::1/128"),
		})

		assert.Equal(t, countCmpNotEquals(without[0]), countCmpNotEquals(with[0]))
		assert.Equal(t, countCmpNotEquals(without[1]), countCmpNotEquals(with[1]))
	})

	t.Run("local prefixes of the other family are ignored", func(t *testing.T) {
		t.Parallel()

		without := makePublicOnlyRuleExprs(publicOnlyActionDrop, nil)
		with := makePublicOnlyRuleExprs(publicOnlyActionDrop, []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
		})

		assert.Equal(t, countCmpNotEquals(without[1]), countCmpNotEquals(with[1]))
	})
}

func Test_publicOnlyPrivateSubnets(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		isIPv4        bool
		localPrefixes []netip.Prefix
		expected      []netip.Prefix
	}{
		"ipv4_defaults": {
			isIPv4: true,
			expected: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/8"),
				netip.MustParsePrefix("172.16.0.0/12"),
				netip.MustParsePrefix("192.168.0.0/16"),
				netip.MustParsePrefix("127.0.0.0/8"),
			},
		},
		"ipv6_defaults": {
			isIPv4: false,
			expected: []netip.Prefix{
				netip.MustParsePrefix("fc00::/7"),
				netip.MustParsePrefix("fe80::/10"),
				netip.MustParsePrefix("::1/128"),
			},
		},
		"local_prefixes_are_appended_and_filtered_by_family": {
			isIPv4: true,
			localPrefixes: []netip.Prefix{
				netip.MustParsePrefix("100.64.0.0/10"),
				netip.MustParsePrefix("fd00::/8"),
			},
			expected: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/8"),
				netip.MustParsePrefix("172.16.0.0/12"),
				netip.MustParsePrefix("192.168.0.0/16"),
				netip.MustParsePrefix("127.0.0.0/8"),
				netip.MustParsePrefix("100.64.0.0/10"),
			},
		},
		"local_prefixes_already_private_are_not_duplicated": {
			isIPv4: false,
			localPrefixes: []netip.Prefix{
				netip.MustParsePrefix("fc00::/7"),
			},
			expected: []netip.Prefix{
				netip.MustParsePrefix("fc00::/7"),
				netip.MustParsePrefix("fe80::/10"),
				netip.MustParsePrefix("::1/128"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subnets := publicOnlyPrivateSubnets(testCase.isIPv4, testCase.localPrefixes)

			assert.Equal(t, testCase.expected, subnets)
		})
	}
}

func Test_ctStateExprs(t *testing.T) {
	t.Parallel()

	const newState = expr.CtStateBitNEW

	testCases := map[string]struct {
		states uint32
	}{
		"new":         {states: newState},
		"multi_state": {states: expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED},
		"untracked":   {states: expr.CtStateBitUNTRACKED},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			exprs := ctStateExprs(testCase.states)

			require.Len(t, exprs, 3)
			assert.Equal(t, &expr.Ct{Key: expr.CtKeySTATE, Register: 1}, exprs[0])
			bitwise, ok := exprs[1].(*expr.Bitwise)
			require.True(t, ok)
			assert.Equal(t, uint32(4), bitwise.Len)
			assert.Equal(t, binaryutil.NativeEndian.PutUint32(testCase.states), bitwise.Mask)
			assert.Equal(t, binaryutil.NativeEndian.PutUint32(0), bitwise.Xor)
			cmp, ok := exprs[2].(*expr.Cmp)
			require.True(t, ok)
			assert.Equal(t, expr.CmpOpNeq, cmp.Op)
			assert.Equal(t, []byte{0x00, 0x00, 0x00, 0x00}, cmp.Data)
		})
	}
}

func Test_connmarkExprs(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		equal  bool
		wantOp expr.CmpOp
	}{
		"equal":     {equal: true, wantOp: expr.CmpOpEq},
		"not_equal": {equal: false, wantOp: expr.CmpOpNeq},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			exprs := connmarkExprs(publicOnlyConnectionMark, testCase.equal)

			require.Len(t, exprs, 2)
			assert.Equal(t, &expr.Ct{Key: expr.CtKeyMARK, Register: 1}, exprs[0])
			cmp, ok := exprs[1].(*expr.Cmp)
			require.True(t, ok)
			assert.Equal(t, testCase.wantOp, cmp.Op)
			assert.Equal(t, binaryutil.NativeEndian.PutUint32(publicOnlyConnectionMark), cmp.Data)
		})
	}
}

func Test_connmarkSetExprs(t *testing.T) {
	t.Parallel()

	exprs := connmarkSetExprs(publicOnlyConnectionMark)

	require.Len(t, exprs, 2)
	immediate, ok := exprs[0].(*expr.Immediate)
	require.True(t, ok)
	assert.Equal(t, uint32(1), immediate.Register)
	assert.Equal(t, binaryutil.NativeEndian.PutUint32(publicOnlyConnectionMark), immediate.Data)
	ct, ok := exprs[1].(*expr.Ct)
	require.True(t, ok)
	// The source register flag is what makes the kernel write the mark, rather
	// than read it into a register.
	assert.True(t, ct.SourceRegister)
	assert.Equal(t, expr.CtKeyMARK, ct.Key)
}

func Test_destinationNotInSubnetsExprs(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		subnets  []netip.Prefix
		expected []expr.Any
	}{
		"no_subnet": {
			subnets:  nil,
			expected: nil,
		},
		"single_ipv4_subnet": {
			subnets: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
			expected: append(nfprotoGuardExprs(true),
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Bitwise{
					SourceRegister: 1, DestRegister: 1, Len: 4,
					Mask: []byte{0xff, 0xff, 0x00, 0x00}, Xor: []byte{0x00, 0x00, 0x00, 0x00},
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{192, 168, 0, 0}},
			),
		},
		"two_ipv4_subnets_are_combined_in_sequence": {
			subnets: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.0/16"),
				netip.MustParsePrefix("10.0.0.0/8"),
			},
			expected: append(nfprotoGuardExprs(true),
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Bitwise{
					SourceRegister: 1, DestRegister: 1, Len: 4,
					Mask: []byte{0xff, 0xff, 0x00, 0x00}, Xor: []byte{0x00, 0x00, 0x00, 0x00},
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{192, 168, 0, 0}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Bitwise{
					SourceRegister: 1, DestRegister: 1, Len: 4,
					Mask: []byte{0xff, 0x00, 0x00, 0x00}, Xor: []byte{0x00, 0x00, 0x00, 0x00},
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{10, 0, 0, 0}},
			),
		},
		"ipv6_subnet": {
			subnets: []netip.Prefix{netip.MustParsePrefix("fc00::/7")},
			expected: append(nfprotoGuardExprs(false),
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
				&expr.Bitwise{
					SourceRegister: 1, DestRegister: 1, Len: 16,
					Mask: []byte{0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
					Xor:  make([]byte, 16),
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
			),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, testCase.expected, destinationNotInSubnetsExprs(testCase.subnets))
		})
	}
}

// testPublicOnlyChain returns a public only chain of the backend-owned table, as
// the kernel returns it when listing the chains.
func testPublicOnlyChain() *nftables.Chain {
	acceptPolicy := nftables.ChainPolicyAccept
	return &nftables.Chain{
		Name:     publicOnlyChainName,
		Table:    &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName},
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(publicOnlyChainPriority),
		Policy:   &acceptPolicy,
	}
}

// isMarked reports whether the expressions write the public only connection mark
// into the conntrack mark of the connection, for a packet of the given IANA
// protocol number (IPv4 or IPv6).
func isMarked(exprs []expr.Any, nfproto uint8) bool {
	guarded := false
	for i, singleExpr := range exprs {
		if cmp, ok := singleExpr.(*expr.Cmp); ok {
			if cmp.Op == expr.CmpOpEq && len(cmp.Data) == 1 && cmp.Data[0] == nfproto {
				guarded = true
			}
			continue
		}

		ct, ok := singleExpr.(*expr.Ct)
		if !ok || ct.Key != expr.CtKeyMARK || !ct.SourceRegister {
			continue
		}

		// The kernel writes the mark from the register 1, which the previous
		// expression must have loaded with the expected value.
		if !guarded || i == 0 {
			return false
		}
		immediate, ok := exprs[i-1].(*expr.Immediate)
		if !ok {
			return false
		}

		return bytes.Equal(immediate.Data, binaryutil.NativeEndian.PutUint32(publicOnlyConnectionMark))
	}

	return false
}

func hasDropVerdict(exprs []expr.Any) bool {
	return hasVerdict(exprs, expr.VerdictDrop)
}

func hasAcceptVerdict(exprs []expr.Any) bool {
	return hasVerdict(exprs, expr.VerdictAccept)
}

func hasVerdict(exprs []expr.Any, kind expr.VerdictKind) bool {
	for _, singleExpr := range exprs {
		if verdict, ok := singleExpr.(*expr.Verdict); ok && verdict.Kind == kind {
			return true
		}
	}

	return false
}

func countCmpNotEquals(exprs []expr.Any) (count int) {
	for _, singleExpr := range exprs {
		if cmp, ok := singleExpr.(*expr.Cmp); ok && cmp.Op == expr.CmpOpNeq {
			count++
		}
	}

	return count
}

// conntrackStateMask returns the conntrack state bits compared by the rule, and
// zero if the rule does not look at the conntrack state. The state is loaded
// into a register and masked, as [ctStateExprs] builds it.
func conntrackStateMask(t *testing.T, rule *nftables.Rule) uint32 {
	t.Helper()

	for i, singleExpr := range rule.Exprs {
		ctExpr, ok := singleExpr.(*expr.Ct)
		if !ok || ctExpr.Key != expr.CtKeySTATE {
			continue
		}
		require.Greater(t, len(rule.Exprs), i+1, "conntrack state should be masked")
		bitwise, ok := rule.Exprs[i+1].(*expr.Bitwise)
		require.True(t, ok, "conntrack state should be masked")

		return binaryutil.NativeEndian.Uint32(bitwise.Mask)
	}

	return 0
}

// comparedSubnets returns the subnets the destination address of the packet is
// compared against for inequality, as built by [destinationNotInSubnetsExprs]:
// a payload load, a bitwise operation with the network mask, and a comparison
// against the network address. The comparisons of the conntrack state and mark
// are left out, since they are not preceded by a payload load.
func comparedSubnets(rule *nftables.Rule) (subnets []netip.Prefix) {
	for i, singleExpr := range rule.Exprs {
		cmp, ok := singleExpr.(*expr.Cmp)
		if !ok || cmp.Op != expr.CmpOpNeq || i < 2 {
			continue
		}
		payload, ok := rule.Exprs[i-2].(*expr.Payload)
		if !ok || payload.Base != expr.PayloadBaseNetworkHeader {
			continue
		}
		bitwise, ok := rule.Exprs[i-1].(*expr.Bitwise)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(cmp.Data)
		if !ok {
			continue
		}
		bits, ok := maskToBits(bitwise.Mask)
		if !ok {
			continue
		}
		subnets = append(subnets, netip.PrefixFrom(addr, bits))
	}

	return subnets
}

// maskToBits returns the number of bits set in the given network mask, and
// reports false when the set bits are not contiguous, which a CIDR mask never
// is.
func maskToBits(mask []byte) (bits int, ok bool) {
	const bitsPerByte = 8

	seenUnset := false
	for _, octet := range mask {
		for shift := range bitsPerByte {
			set := octet&(1<<(bitsPerByte-1-shift)) != 0
			if set {
				if seenUnset {
					return 0, false
				}
				bits++
			} else {
				seenUnset = true
			}
		}
	}

	return bits, true
}

// prefixesOfFamily returns the prefixes of the given address family.
func prefixesOfFamily(prefixes []netip.Prefix, isIPv4 bool) (filtered []netip.Prefix) {
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() == isIPv4 {
			filtered = append(filtered, prefix)
		}
	}

	return filtered
}

// firstGuardedNFproto returns the IANA protocol number of the packets the
// expressions are guarded by, that is the number compared against the nfproto
// meta key, which is 2 for IPv4 and 10 for IPv6.
func firstGuardedNFproto(t *testing.T, exprs []expr.Any) uint8 {
	t.Helper()

	for i, singleExpr := range exprs {
		meta, ok := singleExpr.(*expr.Meta)
		if !ok || meta.Key != expr.MetaKeyNFPROTO {
			continue
		}
		require.Greater(t, len(exprs), i+1)
		cmp, ok := exprs[i+1].(*expr.Cmp)
		require.True(t, ok, "nfproto meta should be followed by a comparison")
		require.Len(t, cmp.Data, 1)

		return cmp.Data[0]
	}

	t.Fatal("no nfproto guard found")

	return 0
}
