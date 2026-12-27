//go:build linux

package nftables

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/nftables"
)

// SetBaseChainsPolicy sets the policy of all the base chains (input, forward,
// output) of the backend-owned table to the given policy (accept or drop).
func (f *Firewall) SetBaseChainsPolicy(_ context.Context, policy string) error {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	chainPolicy, err := parseChainPolicy(policy)
	if err != nil {
		return fmt.Errorf("parsing chain policy: %w", err)
	}

	conn, err := f.dial()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	//nolint:dogsled // the chains are not needed here, only their policy is
	_, _, _, _, err = setupBaseChains(conn, chainPolicy)
	if err != nil {
		return fmt.Errorf("setting up base chains: %w", err)
	}

	err = conn.Flush()
	if err != nil {
		return fmt.Errorf("flushing nftables changes: %w", err)
	}

	return nil
}

func parseChainPolicy(policy string) (*nftables.ChainPolicy, error) {
	switch strings.ToLower(policy) {
	case "accept":
		return new(nftables.ChainPolicyAccept), nil
	case "drop":
		return new(nftables.ChainPolicyDrop), nil
	default:
		return nil, fmt.Errorf("unknown policy: %s", policy)
	}
}
