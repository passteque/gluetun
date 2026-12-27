//go:build linux

package nftables

import (
	"context"
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// AcceptEstablishedRelatedTraffic accepts incoming and outgoing traffic that
// is part of an established or related connection.
func (f *Firewall) AcceptEstablishedRelatedTraffic(_ context.Context) error {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	conn, err := f.dial()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	var noPolicy *nftables.ChainPolicy
	table, inputChain, _, outputChain, err := setupBaseChains(conn, noPolicy)
	if err != nil {
		return fmt.Errorf("setting up base chains: %w", err)
	}

	const establishedRelated = expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
	acceptEstablishedRelated := append(ctStateExprs(establishedRelated),
		&expr.Verdict{Kind: expr.VerdictAccept})

	rules := []*nftables.Rule{
		{Table: table, Chain: inputChain, Exprs: acceptEstablishedRelated},
		{Table: table, Chain: outputChain, Exprs: acceptEstablishedRelated},
	}
	for _, rule := range rules {
		// Even a rule never removed individually is stamped, so every rule of
		// the gluetun table identifies itself, and the hash differs between the
		// input and output chains because the chain is part of it.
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
