//go:build linux

package nftables

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

var errRuleToDeleteNotFound = errors.New("rule not found for removal")

// ruleStampPrefix is the printable prefix of the user data of every rule created
// by this backend, followed by the hexadecimal hash of the rule. See
// [ruleUserData] for the reason of each of its parts.
const ruleStampPrefix = "gluetun:v1:"

// ruleUserData returns the value of the user data attribute to set on a rule
// built with the given table, chain and expressions.
//
// The kernel stores this opaque attribute as it is received, and returns it
// when the rules of a chain are dumped, which makes it the only reliable way
// to find a rule back. Comparing the expressions does not work: the kernel
// normalizes them, for example the interface name of an interface name
// comparison is padded to IFNAMSIZ bytes, so a rule built from the same
// arguments never equals the one present in the kernel.
//
// The value is the hexadecimal representation of a hash of the rule, with a
// version prefix. It is printable ASCII on purpose: the nft command line tool
// parses the user data of a rule as a sequence of netlink attributes, and
// prints what it recognizes as a rule comment. An opaque binary value therefore
// corrupts the output of `nft list ruleset`, which cannot be given back to
// `nft restore` anymore. The first two bytes of a value are read as the native
// endian length of the first attribute: starting with the ASCII prefix below
// gives a length far greater than the value itself, so the parsing stops
// immediately and the user data is left alone. This was verified against a
// kernel, with the nft command line tool v1.1.7: an opaque value makes
// `nft list ruleset` print a rule comment of binary garbage.
func ruleUserData(table *nftables.Table, chain *nftables.Chain, exprs []expr.Any) ([]byte, error) {
	const hashLength = 8

	family := byte(table.Family)
	hash := sha256.New()
	// The Write method of [hash.Hash] never returns an error.
	_, _ = hash.Write([]byte(ruleStampPrefix))
	_, _ = hash.Write([]byte(table.Name))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(chain.Name))
	_, _ = hash.Write([]byte{0})
	for _, singleExpr := range exprs {
		data, err := expr.Marshal(family, singleExpr)
		if err != nil {
			return nil, fmt.Errorf("marshaling %T expression: %w", singleExpr, err)
		}
		_, _ = hash.Write(data)
	}

	return []byte(ruleStampPrefix + hex.EncodeToString(hash.Sum(nil)[:hashLength])), nil
}

// stampRule sets the user data attribute of the rule, used to find the rule
// back in the kernel when removing it. It does nothing if the attribute is
// already set. It must be called before the rule is added to the kernel, and
// the expressions must not be changed afterward.
func stampRule(rule *nftables.Rule) error {
	if rule.UserData != nil {
		return nil
	}

	userData, err := ruleUserData(rule.Table, rule.Chain, rule.Exprs)
	if err != nil {
		return fmt.Errorf("computing user data of rule in chain %s: %w", rule.Chain.Name, err)
	}
	rule.UserData = userData

	return nil
}

// deleteRule queues the deletion of the given rule on the given connection.
// The rule must be one of the tracked rules, otherwise an error wrapping
// [errRuleToDeleteNotFound] is returned.
//
// Since the handle of a rule added with [conn.AddRule] is not known, as the
// library does not parse the netlink echo, the rules of the chain are fetched
// with [conn.GetRules] and the one with the same user data is deleted, using
// the handle returned by the kernel.
//
// The rule stays tracked; the caller must flush the connection and, on
// success, call [Firewall.untrackRule].
func (f *Firewall) deleteRule(conn conn, rule *nftables.Rule) error {
	err := stampRule(rule)
	if err != nil {
		return fmt.Errorf("stamping rule: %w", err)
	}

	if f.trackedRuleIndex(rule) == -1 {
		return fmt.Errorf("%w: %#v", errRuleToDeleteNotFound, rule)
	}

	rules, err := conn.GetRules(rule.Table, rule.Chain)
	if err != nil {
		return fmt.Errorf("fetching rules for deletion: %w", err)
	}

	for _, existing := range rules {
		if !bytes.Equal(existing.UserData, rule.UserData) {
			continue
		}
		err = conn.DelRule(existing)
		if err != nil {
			return err
		}
		return nil
	}

	return fmt.Errorf("%w: no rule with user data %s in chain %s",
		errRuleToDeleteNotFound, rule.UserData, rule.Chain.Name)
}

// trackedRuleIndex returns the index of the first tracked rule having the same
// user data as the given rule, or -1 if the rule is not tracked. The user data
// identifies a rule without ambiguity since it is computed from its table,
// chain and expressions.
func (f *Firewall) trackedRuleIndex(rule *nftables.Rule) int {
	if len(rule.UserData) == 0 {
		return -1
	}

	for i, tracked := range f.rules {
		if bytes.Equal(tracked.UserData, rule.UserData) {
			return i
		}
	}

	return -1
}

// removeTrackedRule removes the tracked rule at the given index, keeping the
// order of the remaining tracked rules.
func (f *Firewall) removeTrackedRule(index int) {
	f.rules = append(f.rules[:index], f.rules[index+1:]...)
}

// untrackRule removes the given rule from the tracked rules, if it is tracked.
func (f *Firewall) untrackRule(rule *nftables.Rule) {
	index := f.trackedRuleIndex(rule)
	if index != -1 {
		f.removeTrackedRule(index)
	}
}
