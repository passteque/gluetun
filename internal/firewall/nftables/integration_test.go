//go:build linux

package nftables

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testIntegrationLogger is a no-op logger for integration tests.
type testIntegrationLogger struct{}

func (testIntegrationLogger) Warnf(string, ...any) {}

// testIntegrationCmdRunner is a no-op command runner for integration tests.
type testIntegrationCmdRunner struct{}

func (testIntegrationCmdRunner) Run(*exec.Cmd) (string, error) { return "", nil }

// setupIntegrationFirewall creates a firewall for a test talking to the kernel,
// and saves the ruleset of the network namespace. The cleanup restores it, and
// verifies the backend-owned table is gone: the restore function cannot report
// an error, and a leaked table with a drop policy would silently break the
// following tests.
func setupIntegrationFirewall(t *testing.T) (f *Firewall, restore func(context.Context)) {
	t.Helper()

	if !IsSupported() {
		t.Skip("nftables not supported by the kernel, skipping")
	}

	f = New(testIntegrationCmdRunner{}, testIntegrationLogger{})

	restore, err := f.SaveAndRestore(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		restore(t.Context())
		tables, err := f.listGluetunTables()
		require.NoError(t, err)
		assert.NotContains(t, tables, gluetunTableName, "backend-owned table leaked")
	})

	return f, restore
}

// TestIntegration_SaveAndRestore_no_leak verifies, against a real kernel,
// that disabling the firewall removes the backend-owned table (no DROP
// policy or rule leak) while pre-existing user state is preserved.
// It is skipped unless GLUETUN_NFTABLES_INTEGRATION=1 is set.
func TestIntegration_SaveAndRestore_no_leak(t *testing.T) {
	if os.Getenv("GLUETUN_NFTABLES_INTEGRATION") != "1" {
		t.Skip("set GLUETUN_NFTABLES_INTEGRATION=1 to run")
	}
	t.Parallel()

	ctx := t.Context()
	f, restore := setupIntegrationFirewall(t)

	const userTableName = "gluetun_int_test_user"

	// Pre-existing user state: a table with a chain and a rule, which must
	// survive the firewall disable.
	userConn, err := nftables.New()
	require.NoError(t, err)
	userTable := userConn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: userTableName})
	userChain := userConn.AddChain(&nftables.Chain{Name: "userchain", Table: userTable})
	userConn.AddRule(&nftables.Rule{
		Table: userTable, Chain: userChain,
		Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
	})
	require.NoError(t, userConn.Flush())
	t.Cleanup(func() {
		userConn.DelTable(userTable)
		_ = userConn.Flush()
	})

	// Simulate an enable: an accept policy (never drops, so the host network
	// is unaffected) plus a tracked rule.
	require.NoError(t, f.SetBaseChainsPolicy(ctx, "accept"))
	require.NoError(t, f.AcceptInputThroughInterface(ctx, "*"))

	tables, err := f.listGluetunTables()
	require.NoError(t, err)
	assert.Contains(t, tables, gluetunTableName)
	assert.Contains(t, tables, userTableName)

	// Disable: the owned table must be gone, the user state preserved.
	restore(ctx)

	tables, err = f.listGluetunTables()
	require.NoError(t, err)
	assert.NotContains(t, tables, gluetunTableName)
	assert.Contains(t, tables, userTableName)

	userRules, err := userConn.GetRules(userTable, userChain)
	require.NoError(t, err)
	assert.Len(t, userRules, 1)
}

// TestIntegration_publicOnlyChain verifies, against a real kernel, that the
// public only chain used to kill the existing connections is created with the
// expected hook, priority and rules, that it is replaced when the methods are
// called again, and that it is removed on request.
//
// It is skipped unless GLUETUN_NFTABLES_INTEGRATION=1 is set. Neither this test
// nor its subtests are marked parallel: they all work on the netfilter ruleset,
// a single shared resource. The other integration test of this file is marked
// parallel, and the two do not fight only because the go test framework resumes
// the parallel tests once every sequential test of the package has run. Adding
// t.Parallel here would break that.
//
//nolint:paralleltest // subtests must run sequentially over a single ruleset
func TestIntegration_publicOnlyChain(t *testing.T) {
	if os.Getenv("GLUETUN_NFTABLES_INTEGRATION") != "1" {
		t.Skip("set GLUETUN_NFTABLES_INTEGRATION=1 to run")
	}

	const (
		markRules   = 4
		actionRules = 2
	)

	ctx := t.Context()
	f, _ := setupIntegrationFirewall(t)

	// The accept policy keeps the network usable, since only the public only
	// chain is under test here.
	require.NoError(t, f.SetBaseChainsPolicy(ctx, "accept"))

	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("the mark action creates the chain", func(t *testing.T) {
		localPrefixes := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}

		err := f.AcceptOutputPublicOnlyNewTraffic(ctx, localPrefixes)

		require.NoError(t, err)
		chain, rules, found := publicOnlyChain(t, f)
		require.True(t, found, "public only chain not found")
		assert.Equal(t, nftables.ChainHookOutput, chain.Hooknum)
		require.NotNil(t, chain.Priority)
		assert.Equal(t, nftables.ChainPriority(publicOnlyChainPriority), *chain.Priority)
		require.NotNil(t, chain.Policy)
		assert.Equal(t, nftables.ChainPolicyAccept, *chain.Policy)
		require.Len(t, rules, markRules)
		assertStampedRules(t, rules)
	})

	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("calling the method again replaces the chain", func(t *testing.T) {
		// Replacing the chain deletes it and creates it again, in the same netlink
		// batch. Several calls in a row check the kernel does not keep the output
		// hook busy with the deletion of the previous chain, and that the rules do
		// not accumulate.
		const calls = 3
		for range calls {
			err := f.AcceptOutputPublicOnlyNewTraffic(ctx, nil)

			require.NoError(t, err)
			_, rules, found := publicOnlyChain(t, f)
			require.True(t, found, "public only chain not found")
			assert.Len(t, rules, markRules, "rules should not accumulate between calls")
		}
	})

	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("the reject action replaces the rules", func(t *testing.T) {
		err := f.RejectOutputPublicTraffic(ctx, nil, false)

		require.NoError(t, err)
		_, rules, found := publicOnlyChain(t, f)
		require.True(t, found, "public only chain not found")
		require.Len(t, rules, actionRules)
		assertStampedRules(t, rules)
	})

	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("the drop action replaces the rules", func(t *testing.T) {
		err := f.DropOutputPublicTraffic(ctx, nil, false)

		require.NoError(t, err)
		_, rules, found := publicOnlyChain(t, f)
		require.True(t, found, "public only chain not found")
		assert.Len(t, rules, actionRules)
	})

	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("removing deletes the chain", func(t *testing.T) {
		err := f.DropOutputPublicTraffic(ctx, nil, true)

		require.NoError(t, err)
		_, _, found := publicOnlyChain(t, f)
		assert.False(t, found, "public only chain still present")

		// Removing a chain which is not there is not an error, since the caller
		// reverts the rules without knowing if they were set.
		err = f.RejectOutputPublicTraffic(ctx, nil, true)
		assert.NoError(t, err)

		// A chain deleted by any of the methods can be created again.
		require.NoError(t, f.AcceptOutputPublicOnlyNewTraffic(ctx, nil))
		_, rules, found := publicOnlyChain(t, f)
		require.True(t, found, "public only chain not created again")
		assert.Len(t, rules, markRules)
	})

	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("the chains of the firewall are left alone", func(t *testing.T) {
		conn, err := f.dialFunc()
		require.NoError(t, err)
		table, found, err := getGluetunTable(conn)
		require.NoError(t, err)
		require.True(t, found, "backend-owned table not found")
		chains, err := conn.ListChains()
		require.NoError(t, err)
		assert.Contains(t, chainNamesOfTable(chains, table), inputChainName)
		assert.Contains(t, chainNamesOfTable(chains, table), outputChainName)
	})
}

// TestIntegration_publicOnlyChain_kills_pre_existing_connections verifies,
// against a real kernel, the behavior of the public only chain: the connections
// established before the chain is in place are dropped, whereas the connections
// created after the chain is in place are marked and go through.
//
// The connections are opened by the test process itself, on a datagram socket, so
// the refusal of the kernel is read as the error of the write sending the packet.
// Nothing is left to the buffering of a command line tool, to a lost packet, nor
// to the delay between the chain and the next packet of another process.
//
// It needs outbound connectivity to a public resolver, and is skipped unless
// GLUETUN_NFTABLES_INTEGRATION=1 is set. Run it in a container or a network
// namespace, since it drops the connections which existed before the chain was
// created, in the network namespace of the test process.
//
//nolint:paralleltest // shares the netfilter ruleset with the other tests
func TestIntegration_publicOnlyChain_kills_pre_existing_connections(t *testing.T) {
	if os.Getenv("GLUETUN_NFTABLES_INTEGRATION") != "1" {
		t.Skip("set GLUETUN_NFTABLES_INTEGRATION=1 to run")
	}

	const (
		// The Cloudflare resolver is used, and any public resolver would do. An
		// address is used to not depend on the resolution of a name, and a resolver
		// is preferred to any other service since it answers a single query, which
		// keeps the round trip short and the connection idle afterwards.
		resolverAddress = "1.1.1.1"
		resolverPort    = "53"
	)

	ctx := t.Context()
	resolver := net.JoinHostPort(resolverAddress, resolverPort)

	f, _ := setupIntegrationFirewall(t)
	require.NoError(t, f.SetBaseChainsPolicy(ctx, "accept"))

	// The kernel only tracks the connections of a network namespace once the
	// conntrack module is loaded, which happens when a rule reads the conntrack
	// state. Doing it here makes the connection below tracked from its first
	// packet, as the connections are in production, where the conntrack table is
	// flushed before the chain is created. Otherwise the connection would look
	// new when the chain loads the module, and would be marked instead of
	// dropped.
	forceConntrackTracking(t, f)

	conn, err := dialResolver(t, resolver)
	if err != nil {
		t.Skipf("no outbound connectivity to the resolver %s, skipping: %s", resolver, err)
	}
	defer conn.Close()

	// The query above was answered, so the kernel has seen a packet going both ways
	// for this connection, which is the premise of the chain under test: it only
	// drops a connection which is not a new one, and marks a new one instead.

	require.NoError(t, f.AcceptOutputPublicOnlyNewTraffic(ctx, nil))

	// The chain is in place while the connection is still open, so the packets it
	// still sends are refused by the kernel, which the write reports as an
	// operation not permitted error. A datagram socket is used rather than a
	// stream one, since a stream socket hands the data to the kernel without
	// waiting for the packet to be sent, and reports nothing when it is refused.
	_, writeErr := conn.Write([]byte(dnsQuery))
	assert.ErrorIs(t, writeErr, syscall.EPERM,
		"the packets of the connection established before the chain should be refused")

	// A new connection is a new one for conntrack, so it is marked by the first
	// rule of the chain and is not dropped by the second one. It goes to the same
	// resolver, which attributes the refusal observed above to the chain rather
	// than to the network.
	newConn, err := dialResolver(t, resolver)
	require.NoError(t, err, "a connection created after the chain should go through")
	defer newConn.Close()
}

// forceConntrackTracking makes the kernel load the conntrack module, so that the
// connections of the network namespace are tracked from their first packet. It
// adds a rule reading the conntrack state, without any verdict, to the output
// chain of the backend-owned table; the caller restores the ruleset afterwards.
func forceConntrackTracking(t *testing.T, f *Firewall) {
	t.Helper()

	conn, err := f.dialFunc()
	require.NoError(t, err)
	table, found, err := getGluetunTable(conn)
	require.NoError(t, err)
	require.True(t, found, "backend-owned table not found")

	chains, err := conn.ListChains()
	require.NoError(t, err)
	var outputChain *nftables.Chain
	for _, chain := range chains {
		if chain.Name != outputChainName || chain.Table == nil ||
			chain.Table.Name != table.Name {
			continue
		}
		outputChain = chain

		break
	}
	require.NotNil(t, outputChain, "output chain not found")

	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: outputChain,
		Exprs: ctStateExprs(expr.CtStateBitNEW),
	})
	require.NoError(t, conn.Flush())
}

// publicOnlyChain looks for the public only chain of the backend-owned table in
// the kernel, and returns it with its rules, as the kernel reports them.
func publicOnlyChain(t *testing.T, f *Firewall) (
	chain *nftables.Chain, rules []*nftables.Rule, found bool,
) {
	t.Helper()

	conn, err := f.dialFunc()
	require.NoError(t, err)
	table, tableFound, err := getGluetunTable(conn)
	require.NoError(t, err)
	if !tableFound {
		return nil, nil, false
	}

	chains, err := conn.ListChains()
	require.NoError(t, err)
	for _, candidate := range chains {
		if candidate.Name != publicOnlyChainName {
			continue
		}
		if candidate.Table == nil || candidate.Table.Name != table.Name ||
			candidate.Table.Family != table.Family {
			continue
		}
		rules, err := conn.GetRules(table, candidate)
		require.NoError(t, err)

		return candidate, rules, true
	}

	return nil, nil, false
}

func chainNamesOfTable(chains []*nftables.Chain, table *nftables.Table) (names []string) {
	for _, chain := range chains {
		if chain.Table == nil || chain.Table.Name != table.Name ||
			chain.Table.Family != table.Family {
			continue
		}
		names = append(names, chain.Name)
	}

	return names
}

// assertStampedRules asserts every rule carries the user data identifying it as
// a rule added by gluetun, which the kernel stores and reports back.
func assertStampedRules(t *testing.T, rules []*nftables.Rule) {
	t.Helper()

	for i, rule := range rules {
		assert.Contains(t, string(rule.UserData), ruleStampPrefix, "rule %d user data", i)
	}
}

// dnsQuery is a DNS query for the A record of example.org, small enough to be a
// single datagram and answered by any resolver.
const dnsQuery = "\x00\x01" + // identification
	"\x01\x00" + // flags: recursion desired
	"\x00\x01" + // questions
	"\x00\x00" + // answer resource records
	"\x00\x00" + // authority resource records
	"\x00\x00" + // additional resource records
	"\x07" + "example" +
	"\x03" + "org" +
	"\x00" +
	"\x00\x01" + // type A
	"\x00\x01" // class IN

// dialResolver opens a UDP connection to the given resolver, sends a DNS query
// and reads the answer, so the kernel has seen packets going both ways. The
// caller is in charge of closing the connection, and keeps it open until then.
// An error is returned rather than the test being failed, since the caller may
// decide the environment does not support the test.
func dialResolver(t *testing.T, resolver string) (net.Conn, error) {
	t.Helper()

	const (
		dialTimeout      = 5 * time.Second
		roundTripTimeout = 5 * time.Second
		// A DNS answer header is 12 bytes, and any answer carries more.
		headerLength = 12
	)

	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(t.Context(), "udp", resolver)
	if err != nil {
		return nil, fmt.Errorf("dialing resolver: %w", err)
	}

	if _, err := conn.Write([]byte(dnsQuery)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("sending dns query: %w", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(roundTripTimeout)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("setting read deadline: %w", err)
	}
	buffer := make([]byte, 512)
	read, err := conn.Read(buffer)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("reading dns answer: %w", err)
	}
	if read <= headerLength {
		conn.Close()
		return nil, fmt.Errorf("reading dns answer: only %d bytes received", read)
	}

	return conn, nil
}

// listGluetunTables lists the names of the current inet tables.
func (f *Firewall) listGluetunTables() ([]string, error) {
	conn, err := f.dialFunc()
	if err != nil {
		return nil, err
	}
	tables, err := conn.ListTables()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, table := range tables {
		if table.Family == nftables.TableFamilyINet {
			names = append(names, table.Name)
		}
	}
	return names, nil
}
