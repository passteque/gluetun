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

	conn, err := f.dialFunc()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	table, inputChain, _, outputChain, err := setupBaseChains(conn, nil)
	if err != nil {
		return fmt.Errorf("setting up base chains: %w", err)
	}

	const establishedRelatedMask = byte(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
	ctStateExprs := []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4, //nolint:mnd
			Mask:           []byte{establishedRelatedMask, 0x00, 0x00, 0x00},
			Xor:            []byte{0x00, 0x00, 0x00, 0x00},
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0x00, 0x00, 0x00, 0x00}},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}

	rules := []*nftables.Rule{
		{Table: table, Chain: inputChain, Exprs: ctStateExprs},
		{Table: table, Chain: outputChain, Exprs: ctStateExprs},
	}
	for _, rule := range rules {
		// Even a rule never removed individually is stamped, so every rule of
		// the gluetun table identifies itself, and the hash differs between the
		// input and output chains because the chain is part of it.
		if err := stampRule(rule); err != nil {
			return err
		}
		conn.AddRule(rule)
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flushing: %w", err)
	}

	return nil
}
