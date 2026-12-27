//go:build linux

package nftables

import (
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

// prefixesOfFamily returns the prefixes of the given address family.
func prefixesOfFamily(prefixes []netip.Prefix, isIPv4 bool) (filtered []netip.Prefix) {
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() == isIPv4 {
			filtered = append(filtered, prefix)
		}
	}

	return filtered
}

// expectedPublicOnlyChain mirrors the production creation of the public only
// base chain.
func expectedPublicOnlyChain(table *nftables.Table) *nftables.Chain {
	acceptPolicy := nftables.ChainPolicyAccept
	return &nftables.Chain{
		Name:     publicOnlyChainName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(publicOnlyChainPriority),
		Policy:   &acceptPolicy,
	}
}

// expectedPublicOnlyMarkExprs mirrors the production composition of the rule
// marking the new connections going to a public destination. The conntrack
// state compared is what makes the chain kill the connections which existed
// before it: the mark rule only matches the new connections.
func expectedPublicOnlyMarkExprs(isIPv4 bool, localPrefixes []netip.Prefix) []expr.Any {
	const newState = expr.CtStateBitNEW
	exprs := ctStateExprs(newState)
	subnets := slices.Concat(publicOnlyExcludedSubnets(isIPv4),
		prefixesOfFamily(localPrefixes, isIPv4))
	exprs = append(exprs, destinationNotInSubnetsExprs(subnets)...)
	return append(exprs, connmarkSetExprs(publicOnlyConnectionMark)...)
}

// expectedPublicOnlyUnmarkedDropExprs mirrors the production composition of
// the second rule of the mark action, dropping the established or related
// connections going to a public destination without the public only mark.
func expectedPublicOnlyUnmarkedDropExprs(isIPv4 bool, localPrefixes []netip.Prefix) []expr.Any {
	const establishedRelated = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	exprs := ctStateExprs(establishedRelated)
	exprs = append(exprs, connmarkExprs(publicOnlyConnectionMark, false)...)
	subnets := slices.Concat(publicOnlyExcludedSubnets(isIPv4),
		prefixesOfFamily(localPrefixes, isIPv4))
	exprs = append(exprs, destinationNotInSubnetsExprs(subnets)...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictDrop})
}

// expectedPublicOnlyDropExprs mirrors the production composition of the rule
// of the drop action, dropping the established or related connections going to
// a public destination, mark or not.
func expectedPublicOnlyDropExprs(isIPv4 bool, localPrefixes []netip.Prefix) []expr.Any {
	const establishedRelated = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	exprs := ctStateExprs(establishedRelated)
	subnets := slices.Concat(publicOnlyExcludedSubnets(isIPv4),
		prefixesOfFamily(localPrefixes, isIPv4))
	exprs = append(exprs, destinationNotInSubnetsExprs(subnets)...)
	return append(exprs, &expr.Verdict{Kind: expr.VerdictDrop})
}

// expectedPublicOnlyRejectExprs mirrors the production composition of the rule
// rejecting the established or related connections going to a public
// destination. The icmpx reject type sends a TCP reset to a TCP connection,
// and an ICMP port unreachable error otherwise, which replaces the two REJECT
// rules of the iptables backend.
func expectedPublicOnlyRejectExprs(isIPv4 bool, localPrefixes []netip.Prefix) []expr.Any {
	const establishedRelated = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	exprs := ctStateExprs(establishedRelated)
	subnets := slices.Concat(publicOnlyExcludedSubnets(isIPv4),
		prefixesOfFamily(localPrefixes, isIPv4))
	exprs = append(exprs, destinationNotInSubnetsExprs(subnets)...)
	return append(exprs, &expr.Reject{
		Type: unix.NFT_REJECT_ICMPX_UNREACH,
		Code: unix.NFT_REJECT_ICMPX_PORT_UNREACH,
	})
}

func Test_Firewall_AcceptOutputPublicOnlyNewTraffic(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			tableExists   bool
			localPrefixes []netip.Prefix
			flushError    error
			expectedError string
		}{
			"table_not_found": {
				expectedError: "backend-owned nftables table not found: gluetun",
			},
			"chain_created": {
				tableExists: true,
			},
			"local_prefixes_are_added_to_the_private_subnets": {
				tableExists:   true,
				localPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
			},
			"flush_fails": {
				tableExists:   true,
				flushError:    errors.New("flush failed"),
				expectedError: "flushing: flush failed",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				var tables []*nftables.Table
				if testCase.tableExists {
					tables = []*nftables.Table{{Family: nftables.TableFamilyINet, Name: gluetunTableName}}
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)

				if !testCase.tableExists {
					err := firewall.AcceptOutputPublicOnlyNewTraffic(t.Context(), testCase.localPrefixes)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				table := tables[0]
				// The public only chain does not exist yet, so nothing is deleted
				// before it is created.
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
				chain := expectedPublicOnlyChain(table)
				mockConn.EXPECT().AddChain(chain).Return(chain)

				// Two rules per address family, the first one marks the new
				// connections and the second one drops the unmarked ones.
				ipv4MarkRule := &nftables.Rule{
					Table: table, Chain: chain,
					Exprs: expectedPublicOnlyMarkExprs(true, testCase.localPrefixes),
				}
				require.NoError(t, stampRule(ipv4MarkRule))
				mockConn.EXPECT().AddRule(ipv4MarkRule).Return(ipv4MarkRule)
				ipv4DropRule := &nftables.Rule{
					Table: table, Chain: chain,
					Exprs: expectedPublicOnlyUnmarkedDropExprs(true, testCase.localPrefixes),
				}
				require.NoError(t, stampRule(ipv4DropRule))
				mockConn.EXPECT().AddRule(ipv4DropRule).Return(ipv4DropRule)
				ipv6MarkRule := &nftables.Rule{
					Table: table, Chain: chain,
					Exprs: expectedPublicOnlyMarkExprs(false, testCase.localPrefixes),
				}
				require.NoError(t, stampRule(ipv6MarkRule))
				mockConn.EXPECT().AddRule(ipv6MarkRule).Return(ipv6MarkRule)
				ipv6DropRule := &nftables.Rule{
					Table: table, Chain: chain,
					Exprs: expectedPublicOnlyUnmarkedDropExprs(false, testCase.localPrefixes),
				}
				require.NoError(t, stampRule(ipv6DropRule))
				mockConn.EXPECT().AddRule(ipv6DropRule).Return(ipv6DropRule)

				mockConn.EXPECT().Flush().Return(testCase.flushError)

				err := firewall.AcceptOutputPublicOnlyNewTraffic(t.Context(), testCase.localPrefixes)

				if testCase.expectedError != "" {
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}
				assert.NoError(t, err)
			})
		}
	})

	t.Run("replace_existing_chain", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockConn := NewMockConn(ctrl)
		firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

		table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
		// The chain already exists, so it is deleted and recreated with the
		// rules which kill the connections established before it.
		existingChain := expectedPublicOnlyChain(table)
		mockConn.EXPECT().ListTables().Return([]*nftables.Table{table}, nil)
		mockConn.EXPECT().ListChains().Return(append(testBaseChains(), existingChain), nil)
		mockConn.EXPECT().DelChain(existingChain)

		chain := expectedPublicOnlyChain(table)
		mockConn.EXPECT().AddChain(chain).Return(chain)
		ipv4MarkRule := &nftables.Rule{
			Table: table, Chain: chain,
			Exprs: expectedPublicOnlyMarkExprs(true, nil),
		}
		require.NoError(t, stampRule(ipv4MarkRule))
		mockConn.EXPECT().AddRule(ipv4MarkRule).Return(ipv4MarkRule)
		ipv4DropRule := &nftables.Rule{
			Table: table, Chain: chain,
			Exprs: expectedPublicOnlyUnmarkedDropExprs(true, nil),
		}
		require.NoError(t, stampRule(ipv4DropRule))
		mockConn.EXPECT().AddRule(ipv4DropRule).Return(ipv4DropRule)
		ipv6MarkRule := &nftables.Rule{
			Table: table, Chain: chain,
			Exprs: expectedPublicOnlyMarkExprs(false, nil),
		}
		require.NoError(t, stampRule(ipv6MarkRule))
		mockConn.EXPECT().AddRule(ipv6MarkRule).Return(ipv6MarkRule)
		ipv6DropRule := &nftables.Rule{
			Table: table, Chain: chain,
			Exprs: expectedPublicOnlyUnmarkedDropExprs(false, nil),
		}
		require.NoError(t, stampRule(ipv6DropRule))
		mockConn.EXPECT().AddRule(ipv6DropRule).Return(ipv6DropRule)
		mockConn.EXPECT().Flush().Return(nil)

		err := firewall.AcceptOutputPublicOnlyNewTraffic(t.Context(), nil)

		assert.NoError(t, err)
	})
}

func Test_Firewall_RejectOutputPublicTraffic(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			tableExists   bool
			localPrefixes []netip.Prefix
			expectedError string
		}{
			"table_not_found": {
				expectedError: "backend-owned nftables table not found: gluetun",
			},
			"chain_created": {
				tableExists: true,
			},
			"local_prefixes_are_added_to_the_private_subnets": {
				tableExists:   true,
				localPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				var tables []*nftables.Table
				if testCase.tableExists {
					tables = []*nftables.Table{{Family: nftables.TableFamilyINet, Name: gluetunTableName}}
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)

				if !testCase.tableExists {
					err := firewall.RejectOutputPublicTraffic(t.Context(), testCase.localPrefixes, false)
					assert.ErrorContains(t, err, testCase.expectedError)
					return
				}

				table := tables[0]
				mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
				chain := expectedPublicOnlyChain(table)
				mockConn.EXPECT().AddChain(chain).Return(chain)

				// One rule per address family.
				ipv4Rule := &nftables.Rule{
					Table: table, Chain: chain,
					Exprs: expectedPublicOnlyRejectExprs(true, testCase.localPrefixes),
				}
				require.NoError(t, stampRule(ipv4Rule))
				mockConn.EXPECT().AddRule(ipv4Rule).Return(ipv4Rule)
				ipv6Rule := &nftables.Rule{
					Table: table, Chain: chain,
					Exprs: expectedPublicOnlyRejectExprs(false, testCase.localPrefixes),
				}
				require.NoError(t, stampRule(ipv6Rule))
				mockConn.EXPECT().AddRule(ipv6Rule).Return(ipv6Rule)

				mockConn.EXPECT().Flush().Return(nil)

				err := firewall.RejectOutputPublicTraffic(t.Context(), testCase.localPrefixes, false)

				assert.NoError(t, err)
			})
		}
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			tableExists   bool
			chainExists   bool
			expectedError string
		}{
			"missing_table": {},
			"missing_chain": {
				tableExists: true,
			},
			"existing_chain": {
				tableExists: true,
				chainExists: true,
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

				var tables []*nftables.Table
				if testCase.tableExists {
					tables = []*nftables.Table{{Family: nftables.TableFamilyINet, Name: gluetunTableName}}
				}
				mockConn.EXPECT().ListTables().Return(tables, nil)
				if !testCase.tableExists {
					err := firewall.RejectOutputPublicTraffic(t.Context(), nil, true)
					assert.NoError(t, err)
					return
				}

				chains := testBaseChains()
				var existingChain *nftables.Chain
				if testCase.chainExists {
					existingChain = expectedPublicOnlyChain(tables[0])
					chains = append(chains, existingChain)
					// Only the deletion of an existing chain is flushed.
					mockConn.EXPECT().DelChain(existingChain)
					mockConn.EXPECT().Flush().Return(nil)
				}
				mockConn.EXPECT().ListChains().Return(chains, nil)

				err := firewall.RejectOutputPublicTraffic(t.Context(), nil, true)

				assert.NoError(t, err)
			})
		}
	})
}

func Test_Firewall_DropOutputPublicTraffic(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		localPrefixes []netip.Prefix
	}{
		"no_local_prefixes": {},
		"local_prefixes_are_added_to_the_private_subnets": {
			localPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			firewall := &Firewall{dial: func() (conn, error) { return mockConn, nil }}

			table := &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName}
			mockConn.EXPECT().ListTables().Return([]*nftables.Table{table}, nil)
			mockConn.EXPECT().ListChains().Return(testBaseChains(), nil)
			chain := expectedPublicOnlyChain(table)
			mockConn.EXPECT().AddChain(chain).Return(chain)

			// One rule per address family, dropping the established or related
			// connections going to a public destination.
			ipv4Rule := &nftables.Rule{
				Table: table, Chain: chain,
				Exprs: expectedPublicOnlyDropExprs(true, testCase.localPrefixes),
			}
			require.NoError(t, stampRule(ipv4Rule))
			mockConn.EXPECT().AddRule(ipv4Rule).Return(ipv4Rule)
			ipv6Rule := &nftables.Rule{
				Table: table, Chain: chain,
				Exprs: expectedPublicOnlyDropExprs(false, testCase.localPrefixes),
			}
			require.NoError(t, stampRule(ipv6Rule))
			mockConn.EXPECT().AddRule(ipv6Rule).Return(ipv6Rule)

			mockConn.EXPECT().Flush().Return(nil)

			err := firewall.DropOutputPublicTraffic(t.Context(), testCase.localPrefixes, false)

			assert.NoError(t, err)
		})
	}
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

	testCases := map[string]struct {
		mark uint32
	}{
		"public_only_mark": {mark: publicOnlyConnectionMark},
		"zero_mark":        {},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			exprs := connmarkSetExprs(testCase.mark)

			require.Len(t, exprs, 2)
			immediate, ok := exprs[0].(*expr.Immediate)
			require.True(t, ok)
			assert.Equal(t, uint32(1), immediate.Register)
			assert.Equal(t, binaryutil.NativeEndian.PutUint32(testCase.mark), immediate.Data)
			ct, ok := exprs[1].(*expr.Ct)
			require.True(t, ok)
			// The source register flag is what makes the kernel write the mark, rather
			// than read it into a register.
			assert.True(t, ct.SourceRegister)
			assert.Equal(t, expr.CtKeyMARK, ct.Key)
		})
	}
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

func countCmpNotEquals(exprs []expr.Any) (count int) {
	for _, singleExpr := range exprs {
		if cmp, ok := singleExpr.(*expr.Cmp); ok && cmp.Op == expr.CmpOpNeq {
			count++
		}
	}

	return count
}
