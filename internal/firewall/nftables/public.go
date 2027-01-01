//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	// publicOnlyChainName is the name of the base chain created on the output
	// hook of the backend-owned table. Its priority is one below the output
	// base chain, so it is evaluated before the firewall's own rules.
	publicOnlyChainName = "public_only"

	// publicOnlyConnectionMark is the mark set on the connections created while
	// the public only chain is in place, which distinguishes them from the
	// connections that already existed. It is the same mark as the iptables
	// backend, which never runs at the same time. Nothing else in gluetun writes
	// the connection mark, only the packet mark used to route the VPN traffic.
	publicOnlyConnectionMark = 0x567

	// publicOnlyChainPriority is the priority of the public only base chain, one
	// below the priority of the firewall chains (nftables.ChainPriorityFilter),
	// so it is evaluated first. It stays above the conntrack priority
	// (-nftables.ChainPriorityConntrack), so the conntrack state and marks are
	// available, which the nft CLI renders as 'filter - 1'.
	publicOnlyChainPriority = -1
)

// errGluetunTableNotFound is returned when the backend-owned table does not
// exist, which happens when the firewall is not enabled, since the table is
// created when the firewall is enabled and removed when it is disabled.
var errGluetunTableNotFound = errors.New("backend-owned nftables table not found")

// publicOnlyAction tells what the public only chain does with the established
// or related traffic going to a public destination.
type publicOnlyAction uint8

const (
	// publicOnlyActionMark marks the new connections going to a public
	// destination, and drops the established or related ones going to a public
	// destination which are not marked, that is the connections which existed
	// before the chain was in place.
	publicOnlyActionMark publicOnlyAction = iota
	// publicOnlyActionReject rejects the established or related connections
	// going to a public destination, with a TCP reset for TCP connections and
	// an ICMP port unreachable error otherwise.
	publicOnlyActionReject
	// publicOnlyActionDrop drops the established or related connections going
	// to a public destination.
	publicOnlyActionDrop
)

// AcceptOutputPublicOnlyNewTraffic kills the connections which existed before
// the firewall was enabled, when the conntrack tables cannot be flushed.
//
// It creates the public only base chain, evaluated before the output chain of
// the firewall, which marks the new connections going to a public destination,
// and drops the established or related ones going to a public destination
// without that mark. Therefore connections created from now on are accepted,
// while the pre-existing ones are killed. Nothing is accepted by this chain, so
// the output chain of the firewall keeps deciding on every packet, and traffic
// going to a local network is never filtered.
//
// The connection to the VPN server is a pre-existing one going to a public
// destination, and is killed as well: the VPN client reconnects and the new
// connection is marked and accepted. The iptables backend behaves the same.
//
// Calling this function again replaces the chain. The chain goes away with the
// table when the firewall is disabled.
func (f *Firewall) AcceptOutputPublicOnlyNewTraffic(_ context.Context,
	localPrefixes []netip.Prefix,
) error {
	return f.setPublicOnlyChain(publicOnlyActionMark, localPrefixes)
}

// RejectOutputPublicTraffic rejects the established or related connections
// going to a public destination, which kills the connections which existed
// before the firewall was enabled. The caller is expected to remove the rules
// after a short while, since rejecting them forever would also reject the
// connections created in the meantime. If remove is true, the rules are
// removed instead of created.
func (f *Firewall) RejectOutputPublicTraffic(_ context.Context,
	localPrefixes []netip.Prefix, remove bool,
) error {
	return f.applyPublicOnlyChain(publicOnlyActionReject, localPrefixes, remove)
}

// DropOutputPublicTraffic drops the established or related connections going to
// a public destination, which kills the connections which existed before the
// firewall was enabled. The caller is expected to remove the rules after a short
// while, since dropping them forever would also drop the connections created in
// the meantime. If remove is true, the rules are removed instead of created.
func (f *Firewall) DropOutputPublicTraffic(_ context.Context,
	localPrefixes []netip.Prefix, remove bool,
) error {
	return f.applyPublicOnlyChain(publicOnlyActionDrop, localPrefixes, remove)
}

func (f *Firewall) applyPublicOnlyChain(action publicOnlyAction,
	localPrefixes []netip.Prefix, remove bool,
) error {
	if remove {
		return f.removePublicOnlyChain()
	}

	return f.setPublicOnlyChain(action, localPrefixes)
}

// setPublicOnlyChain creates the public only chain and its rules, replacing any
// existing one so the function can be called more than once. The chain and its
// rules are sent in a single netlink batch, hence in a single kernel
// transaction: either the whole chain is in place, or nothing changes.
func (f *Firewall) setPublicOnlyChain(action publicOnlyAction, localPrefixes []netip.Prefix) error {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	conn, err := f.dial()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	table, found, err := getGluetunTable(conn)
	if err != nil {
		return fmt.Errorf("getting gluetun table: %w", err)
	} else if !found {
		return fmt.Errorf("%w: %s", errGluetunTableNotFound, gluetunTableName)
	}

	_, err = deletePublicOnlyChain(conn, table)
	if err != nil {
		return fmt.Errorf("deleting public only chain: %w", err)
	}

	acceptPolicy := nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{
		Name:     publicOnlyChainName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(publicOnlyChainPriority),
		Policy:   &acceptPolicy,
	})

	for _, ruleExprs := range makePublicOnlyRuleExprs(action, localPrefixes) {
		rule := &nftables.Rule{Table: table, Chain: chain, Exprs: ruleExprs}
		err = stampRule(rule)
		if err != nil {
			return fmt.Errorf("stamping rule: %w", err)
		}
		conn.AddRule(rule)
	}

	err = conn.Flush()
	if err != nil {
		return fmt.Errorf("flushing: %w", err)
	}

	return nil
}

// removePublicOnlyChain removes the public only chain if it exists, and does
// nothing if it does not.
func (f *Firewall) removePublicOnlyChain() error {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	conn, err := f.dial()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	table, found, err := getGluetunTable(conn)
	if err != nil {
		return fmt.Errorf("getting gluetun table: %w", err)
	} else if !found {
		return nil
	}

	deleted, err := deletePublicOnlyChain(conn, table)
	if err != nil {
		return fmt.Errorf("deleting public only chain: %w", err)
	}
	if !deleted {
		return nil
	}

	err = conn.Flush()
	if err != nil {
		return fmt.Errorf("flushing: %w", err)
	}

	return nil
}

// deletePublicOnlyChain deletes the public only chain of the table if it exists,
// without flushing the changes, and reports whether it deleted it.
func deletePublicOnlyChain(conn conn, table *nftables.Table) (deleted bool, err error) {
	chains, err := conn.ListChains()
	if err != nil {
		return false, fmt.Errorf("listing chains: %w", err)
	}
	for _, chain := range chains {
		if chain.Name != publicOnlyChainName {
			continue
		}
		if chain.Table == nil || chain.Table.Name != table.Name ||
			chain.Table.Family != table.Family {
			continue
		}
		conn.DelChain(chain)
		return true, nil
	}

	return false, nil
}

// makePublicOnlyRuleExprs returns the expressions of each rule of the public
// only chain, in the order in which they are evaluated, one rule per address
// family. The local network prefixes are added to the private subnets which are
// never filtered, since they can be globally routed and existing connections to
// them should not be blocked.
func makePublicOnlyRuleExprs(action publicOnlyAction,
	localPrefixes []netip.Prefix,
) [][]expr.Any {
	const establishedRelated = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED

	// Two rules per address family at most, since only the mark action needs a
	// second rule, to drop the connections which are not marked.
	const maxRules = 4
	ruleExprs := make([][]expr.Any, 0, maxRules)
	for _, isIPv4 := range []bool{true, false} {
		// Only the destinations outside of the private subnets are matched, so
		// that local networks are never filtered, like the iptables backend
		// which uses a RETURN rule for them.
		publicDestinations := destinationNotInSubnetsExprs(publicOnlyPrivateSubnets(isIPv4, localPrefixes))

		switch action {
		case publicOnlyActionMark:
			markExprs := ctStateExprs(expr.CtStateBitNEW)
			markExprs = append(markExprs, publicDestinations...)
			markExprs = append(markExprs, connmarkSetExprs(publicOnlyConnectionMark)...)

			dropExprs := ctStateExprs(establishedRelated)
			dropExprs = append(dropExprs, connmarkExprs(publicOnlyConnectionMark, false)...)
			dropExprs = append(dropExprs, publicDestinations...)
			dropExprs = append(dropExprs, &expr.Verdict{Kind: expr.VerdictDrop})

			ruleExprs = append(ruleExprs, markExprs, dropExprs)

		case publicOnlyActionReject:
			rejectExprs := ctStateExprs(establishedRelated)
			rejectExprs = append(rejectExprs, publicDestinations...)
			// The icmpx reject type sends a TCP reset to a TCP connection, and an
			// ICMP port unreachable error otherwise, for both IPv4 and IPv6. It
			// replaces the two REJECT rules of the iptables backend.
			rejectExprs = append(rejectExprs, &expr.Reject{
				Type: unix.NFT_REJECT_ICMPX_UNREACH,
				Code: unix.NFT_REJECT_ICMPX_PORT_UNREACH,
			})
			ruleExprs = append(ruleExprs, rejectExprs)

		case publicOnlyActionDrop:
			dropExprs := ctStateExprs(establishedRelated)
			dropExprs = append(dropExprs, publicDestinations...)
			dropExprs = append(dropExprs, &expr.Verdict{Kind: expr.VerdictDrop})
			ruleExprs = append(ruleExprs, dropExprs)
		}
	}

	return ruleExprs
}

// publicOnlyPrivateSubnets returns the subnets of the given address family which
// are not considered public, that is the private and special use ranges of the
// family, completed with the local network prefixes given by the caller.
func publicOnlyPrivateSubnets(isIPv4 bool, localPrefixes []netip.Prefix) []netip.Prefix {
	var subnets []netip.Prefix
	if isIPv4 {
		subnets = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("127.0.0.0/8"),
		}
	} else {
		subnets = []netip.Prefix{
			netip.MustParsePrefix("fc00::/7"),
			netip.MustParsePrefix("fe80::/10"),
			netip.MustParsePrefix("::1/128"),
		}
	}

	for _, localPrefix := range localPrefixes {
		if localPrefix.Addr().Is4() != isIPv4 {
			continue
		}
		if slices.Contains(subnets, localPrefix) {
			continue
		}
		subnets = append(subnets, localPrefix)
	}

	return subnets
}
