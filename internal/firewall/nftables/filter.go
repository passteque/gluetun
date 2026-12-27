//go:build linux

package nftables

import (
	"fmt"

	"github.com/google/nftables"
)

const (
	// gluetunTableName is the name of the inet table exclusively owned by
	// the nftables firewall backend. All its chains (input, forward, output,
	// prerouting) are created and deleted by the backend, so that
	// user-defined tables, chains, and rules are never modified.
	gluetunTableName = "gluetun"
	inputChainName   = "input"
	forwardChainName = "forward"
	outputChainName  = "output"
)

// getGluetunTable returns the backend-owned inet table if it exists.
func getGluetunTable(conn conn) (table *nftables.Table, found bool, err error) {
	tables, err := conn.ListTables()
	if err != nil {
		return nil, false, fmt.Errorf("listing tables: %w", err)
	}
	for _, table := range tables {
		if table.Family == nftables.TableFamilyINet && table.Name == gluetunTableName {
			return table, true, nil
		}
	}
	return nil, false, nil
}

// setupBaseChains ensures that the backend-owned table and its three base
// filter chains (input, forward, output) exist, returning them.
// If policy is non-nil, it is applied to each of the base chains, existing or
// newly created.
func setupBaseChains(conn conn, policy *nftables.ChainPolicy) (table *nftables.Table,
	inputChain, forwardChain, outputChain *nftables.Chain,
	err error,
) {
	table, found, err := getGluetunTable(conn)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("getting gluetun table: %w", err)
	}
	if !found {
		table = conn.AddTable(&nftables.Table{
			Family: nftables.TableFamilyINet,
			Name:   gluetunTableName,
		})
	}

	existingChains := make(map[string]*nftables.Chain)
	if found {
		chains, err := conn.ListChains()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("listing chains: %w", err)
		}
		for _, chain := range chains {
			if chain.Table.Family == table.Family && chain.Table.Name == table.Name {
				existingChains[chain.Name] = chain
			}
		}
	}

	inputChain = ensureChain(conn, table, existingChains, policy,
		inputChainName, nftables.ChainHookInput)
	forwardChain = ensureChain(conn, table, existingChains, policy,
		forwardChainName, nftables.ChainHookForward)
	outputChain = ensureChain(conn, table, existingChains, policy,
		outputChainName, nftables.ChainHookOutput)

	return table, inputChain, forwardChain, outputChain, nil
}

// ensureChain returns the chain with the given name and hook of the given
// table, creating it if it does not exist yet. If policy is non-nil, it is
// applied to the chain, existing or newly created.
func ensureChain(conn conn, table *nftables.Table,
	existingChains map[string]*nftables.Chain, policy *nftables.ChainPolicy,
	name string, hooknum *nftables.ChainHook,
) *nftables.Chain {
	chain, ok := existingChains[name]
	if ok {
		if policy != nil {
			chain.Policy = policy
			conn.AddChain(chain)
		}
		return chain
	}

	return conn.AddChain(&nftables.Chain{
		Name:     name,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  hooknum,
		Priority: nftables.ChainPriorityFilter,
		Policy:   policy,
	})
}
