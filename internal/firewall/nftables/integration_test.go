//go:build linux

package nftables

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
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
// It needs outbound connectivity, and is skipped unless
// GLUETUN_NFTABLES_INTEGRATION=1 is set. Run it in a container or a network
// namespace, since it drops the connections to a public address which existed
// before the chain was created, in the network namespace of the test process.
//
//nolint:paralleltest // shares the netfilter ruleset with the other tests
func TestIntegration_publicOnlyChain_kills_pre_existing_connections(t *testing.T) {
	if os.Getenv("GLUETUN_NFTABLES_INTEGRATION") != "1" {
		t.Skip("set GLUETUN_NFTABLES_INTEGRATION=1 to run")
	}

	const (
		publicAddress = "8.8.8.8"
		pingInterval  = time.Second
		// The number of packets of the ping started before the chain is created.
		// It is large so the command is still running, and its connection still in
		// use, when the chain is created and starts refusing its packets.
		preExistingPackets = 30
		// The delay left to the first reply, proving the connection is established
		// before the chain is created, and to the first refusal, proving the
		// packets of that connection are dropped once the chain is in place. Both
		// are far above the round-trip time, so reaching one of them means the
		// behavior under test is not the one expected, and the test says so.
		establishTimeout = 10 * time.Second
		refusalTimeout   = 10 * time.Second
		// The number of packets of the ping checking the outbound connectivity.
		connectivityPackets = 3
		// The number of packets of the ping started once the chain is in place.
		newConnectionPackets = 4
		// What the ping command line tool reports when the kernel refuses to send
		// one of its packets, whatever the implementation of the tool.
		refusedPacketText = "operation not permitted"
	)

	ctx := t.Context()
	// The ping command sends packets for longer than the assertions need, so it
	// gets a cancellable context to stop it once they are done.
	pingCtx, cancelPing := context.WithCancel(ctx)
	defer cancelPing()

	if _, err := exec.LookPath("ping"); err != nil {
		t.Skip("ping command not available, skipping")
	}
	// A packet lost by the network is not exceptional, so the connectivity is only
	// considered missing when nothing at all comes back, rather than skipping a
	// test which could run.
	if received, total := runPing(t, publicAddress, connectivityPackets, pingInterval); received == 0 {
		t.Skipf("no outbound connectivity to %s, skipping (%d/%d packets received)",
			publicAddress, received, total)
	}

	f, _ := setupIntegrationFirewall(t)
	require.NoError(t, f.SetBaseChainsPolicy(ctx, "accept"))

	// The kernel only tracks the connections of a network namespace once the
	// conntrack module is loaded, which happens when a rule reads the conntrack
	// state. Doing it here makes the ping below tracked from its first packet,
	// as the connections are in production, where the conntrack table is flushed
	// before the chain is created. Otherwise the ping would look new when the
	// chain loads the module, and would be marked instead of dropped.
	forceConntrackTracking(t, f)

	// All the packets of a single ping use the same ICMP identifier, hence
	// conntrack considers them a single connection, which the kernel sees as
	// established once it has received a reply.
	//nolint:gosec // arguments are test constants
	pingCmd := exec.CommandContext(pingCtx, "ping", "-c", strconv.Itoa(preExistingPackets),
		"-i", strconv.Itoa(int(pingInterval.Seconds())), "-W", "1", publicAddress)
	// The output of the command goes to a file, so it can be read while the
	// command runs, which a bytes.Buffer would not allow without a race.
	outputFile, err := os.CreateTemp(t.TempDir(), "pre-existing-ping-*.txt")
	require.NoError(t, err)
	pingCmd.Stdout = outputFile
	pingCmd.Stderr = outputFile
	require.NoError(t, pingCmd.Start())
	outputPath := outputFile.Name()

	// The connection must be established before the chain is created, otherwise
	// its first packet looks new to conntrack and is marked by the chain instead
	// of dropped, which makes the test assert nothing. The first reply is waited
	// for instead of a fixed delay being left, since the time to the first reply
	// depends on the network, and a lost first packet is not exceptional.
	establishedOutput := waitForOutputFile(t, outputPath, "a first reply",
		func(output string) bool { return len(pingReplies.FindAllString(output, -1)) > 0 },
		establishTimeout)
	repliesBeforeChain := len(pingReplies.FindAllString(establishedOutput, -1))

	require.NoError(t, f.AcceptOutputPublicOnlyNewTraffic(ctx, nil))

	// The chain is in place while the connection is still in use, so the packets
	// still to be sent are refused by the kernel, which the command reports as
	// operation not permitted. The report is waited for, since the delay between
	// the chain being loaded and the next packet of the command depends on when
	// that packet is sent.
	refusedOutput := waitForOutputFile(t, outputPath, "a refused packet",
		func(output string) bool {
			return strings.Contains(strings.ToLower(output), refusedPacketText)
		},
		refusalTimeout)
	cancelPing()
	// The exit code is discarded, since canceling tells it was stopped, and the
	// number of packets it managed to send is not of interest.
	_ = pingCmd.Wait()

	// Only one reply can still be in flight when the chain is created, so the
	// connection does not recover once the kernel refuses its packets.
	assert.LessOrEqual(t, len(pingReplies.FindAllString(refusedOutput, -1)),
		repliesBeforeChain+1,
		"the connection established before the chain should stay dropped:\n%s", refusedOutput)

	// A new connection is a new one for conntrack, so it is marked by the first
	// rule of the chain and is not dropped by the second one. It goes through
	// the same chain to the same destination, which attributes the loss observed
	// above to the chain rather than to the network. A single packet lost by the
	// network is tolerated.
	newTransmitted, newReceived := runPing(t, publicAddress, newConnectionPackets, pingInterval)
	assert.Equal(t, newConnectionPackets, newTransmitted, "all packets should be sent")
	assert.GreaterOrEqual(t, newReceived, newTransmitted-1,
		"a connection created after the chain should go through")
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

// readOutputFile returns what has been written to the given file so far, which a
// running command writes to as a separate process.
func readOutputFile(t *testing.T, filepath string) string {
	t.Helper()

	content, err := os.ReadFile(filepath)
	require.NoError(t, err)

	return string(content)
}

// runPing runs the ping command line tool against the given address, and returns
// the number of transmitted and received packets. Packets can be lost, either
// because of the network or because of the firewall rules under test, hence no
// error is reported in that case.
func runPing(t *testing.T, address string, count int, interval time.Duration) (
	transmitted, received int,
) {
	t.Helper()

	ctx := t.Context()
	intervalSeconds := strconv.Itoa(int(interval.Seconds()))
	//nolint:gosec // arguments are test constants
	output, err := exec.CommandContext(ctx, "ping", "-c", strconv.Itoa(count),
		"-i", intervalSeconds, "-W", "1", address).CombinedOutput()
	if err != nil && len(output) == 0 {
		t.Fatalf("running ping: %s", err)
	}

	return parsePingStatistics(t, string(output))
}

// pingReplies matches the lines of the ping command line tool output telling a
// packet was received, for example '64 bytes from 8.8.8.8: seq=0 ttl=42'.
var pingReplies = regexp.MustCompile(`(?m)^\d+ bytes from `)

// pingStatistics matches the statistics line of the ping command line tool, for
// example '8 packets transmitted, 2 received, 75% packet loss, time 7007ms'.
var pingStatistics = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)

func parsePingStatistics(t *testing.T, output string) (transmitted, received int) {
	t.Helper()

	matches := pingStatistics.FindStringSubmatch(output)
	if matches == nil {
		t.Fatalf("no ping statistics found in output:\n%s", output)
	}
	var err error
	transmitted, err = strconv.Atoi(matches[1])
	require.NoError(t, err)
	received, err = strconv.Atoi(matches[2])
	require.NoError(t, err)

	return transmitted, received
}

// waitForOutputFile reads the given file until its content matches, and returns
// that content. The description tells what is waited for, in the failure
// message, which also carries everything read until the timeout elapses. A
// command writes to the file as a separate process, so the content grows while
// the command runs.
func waitForOutputFile(t *testing.T, filepath string, description string,
	match func(output string) bool, timeout time.Duration,
) string {
	t.Helper()

	ctx := t.Context()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	timeoutTimer := time.NewTimer(timeout)
	defer timeoutTimer.Stop()

	var output string
	for {
		output = readOutputFile(t, filepath)
		if match(output) {
			return output
		}

		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s in %s: %s, content so far:\n%s",
				description, filepath, ctx.Err(), output)
		case <-timeoutTimer.C:
			t.Fatalf("waiting for %s in %s, timed out after %s, content so far:\n%s",
				description, filepath, timeout, output)
		case <-ticker.C:
		}
	}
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
