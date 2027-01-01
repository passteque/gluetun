//go:build integration && linux

package firewall

import (
	"context"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	nftableslib "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/qdm12/gluetun/internal/command"
	"github.com/qdm12/gluetun/internal/firewall/nftables"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/routing"
	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// TestIntegration_nftables runs the whole firewall enable and disable sequence
// against the kernel, with the nftables implementation. It verifies the rules
// added by the kernel are accepted, that the dynamic updates add and remove a
// single rule each, and that disabling leaves no rule behind.
//
// Run it with the following command, in a network namespace where the DROP
// policies set by the firewall are harmless:
//
//	go test -tags=integration -run TestIntegration_nftables ./internal/firewall
//
// The subtests must run sequentially over a single ruleset.
func TestIntegration_nftables(t *testing.T) { //nolint:tparallel
	t.Parallel()
	if !nftables.IsSupported() {
		t.Skip("nftables is not supported on this system")
	}

	ctx := t.Context()
	conn := newE2EConnection(t)

	// A netlinker which flushes conntrack successfully, so the firewall does
	// not fall back on the public output traffic rules, which the nftables
	// implementation does not support. The firewall is enabled twice.
	ctrl := gomock.NewController(t)
	netlinker := NewMockNetlinker(ctrl)
	netlinker.EXPECT().FlushConntrack().Return(nil).Times(2)

	// Pre-existing state not owned by the firewall, which must survive.
	const userTableName = "gluetun_e2e_user"
	userTable := conn.AddTable(&nftableslib.Table{
		Family: nftableslib.TableFamilyINet,
		Name:   userTableName,
	})
	userChain := conn.AddChain(&nftableslib.Chain{
		Name:  "userchain",
		Table: userTable,
		Type:  nftableslib.ChainTypeFilter,
	})
	conn.AddRule(&nftableslib.Rule{
		Table: userTable,
		Chain: userChain,
		Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
	})
	require.NoError(t, conn.Flush())
	t.Cleanup(func() {
		conn.DelTable(userTable)
		_ = conn.Flush()
	})

	const (
		vpnIP           = "203.0.113.7"
		vpnPort         = uint16(1194)
		tunnelIntf      = "tun0"
		lanIntf         = "eth0"
		lanIP           = "192.168.1.10"
		lanSubnet       = "192.168.1.0/24"
		outboundSubnet  = "198.51.100.0/24"
		inputPort       = uint16(8000)
		sourcePort      = uint16(18080)
		redirectedPort  = uint16(18081)
		additionalPort  = uint16(8888)
		updatedVpnIP    = "203.0.113.8"
		gluetunTable    = "gluetun"
		inputChain      = "input"
		forwardChain    = "forward"
		outputChain     = "output"
		preroutingChain = "prerouting"
	)

	logger := log.New(log.SetWriters(io.Discard))
	defaultRoutes := []routing.DefaultRoute{{
		NetInterface: lanIntf,
		Gateway:      netip.MustParseAddr("192.168.1.1"),
		AssignedIP:   netip.MustParseAddr(lanIP),
		Family:       netlink.FamilyV4,
	}}
	localNetworks := []routing.LocalNetwork{{
		IPNet:         netip.MustParsePrefix(lanSubnet),
		InterfaceName: lanIntf,
		IP:            netip.MustParseAddr(lanIP),
	}}

	config, err := NewConfig(ctx, "nftables", logger, logger, command.New(), netlinker,
		defaultRoutes, localNetworks, "")
	require.NoError(t, err)

	// Everything is set before enabling the firewall, so only the internal
	// state is updated, and the rules are added by the enable sequence.
	require.NoError(t, config.SetVPNConnection(ctx, models.Connection{
		Type:     "openvpn",
		IP:       netip.MustParseAddr(vpnIP),
		Port:     vpnPort,
		Protocol: "udp",
	}, tunnelIntf))
	require.NoError(t, config.SetOutboundSubnets(ctx,
		[]netip.Prefix{netip.MustParsePrefix(outboundSubnet)}))
	require.NoError(t, config.SetAllowedPort(ctx, inputPort, tunnelIntf))
	require.NoError(t, config.RedirectPort(ctx, tunnelIntf, sourcePort, redirectedPort))

	require.NoError(t, config.SetEnabled(ctx, true))
	t.Cleanup(func() { _ = config.SetEnabled(context.Background(), false) })
	dumpRuleset(t, "after enable")

	table := requireTable(t, conn, gluetunTable)
	chains := chainsOfTable(t, conn, table)
	for _, chainName := range []string{inputChain, forwardChain, outputChain} {
		chain := chains[chainName]
		require.NotNil(t, chain, "chain %s not found", chainName)
		require.NotNil(t, chain.Policy)
		assert.Equal(t, nftableslib.ChainPolicyDrop, *chain.Policy,
			"chain %s policy", chainName)
	}
	prerouting := chains[preroutingChain]
	require.NotNil(t, prerouting, "chain %s not found", preroutingChain)
	assert.Equal(t, nftableslib.ChainTypeNAT, prerouting.Type)

	ruleCount := func(chainName string) int {
		rules, err := conn.GetRules(table, chains[chainName])
		require.NoError(t, err)
		return len(rules)
	}

	// Rules added by the enable sequence, for the configuration set above.
	// The input chain accepts the loopback, the established and related traffic,
	// the IPv6 multicast input and the LAN subnet, plus two TCP and UDP rules
	// for the allowed input port and two for the redirected port.
	// The output chain accepts the loopback, the established and related traffic,
	// the VPN connection, the LAN subnet, the IPv6 multicast output and the
	// outbound subnet. The prerouting chain has the TCP and UDP redirections.
	// The tunnel interface output rule is not part of this: it is added by
	// [Config.SetVPNConnection], once the firewall is enabled.
	const (
		enabledInputRules      = 8
		enabledForwardRules    = 0
		enabledOutputRules     = 6
		enabledPreroutingRules = 2
	)
	// A port is opened, and a port is redirected, for both the TCP and UDP
	// protocols, whereas an outbound subnet is a single rule.
	const (
		portRules       = 2
		outboundSubnets = 1
	)
	assert.Equal(t, enabledInputRules, ruleCount(inputChain), "input rules")
	assert.Equal(t, enabledForwardRules, ruleCount(forwardChain), "forward rules")
	assert.Equal(t, enabledOutputRules, ruleCount(outputChain), "output rules")
	assert.Equal(t, enabledPreroutingRules, ruleCount(preroutingChain), "prerouting rules")

	assertRulesIdentifyThemselves(t, conn, table, chains,
		[]string{inputChain, forwardChain, outputChain, preroutingChain})

	// The subtests change the same kernel ruleset, so they run one after the
	// other, and the rule counts of each step depend on the previous one.
	//nolint:paralleltest // subtests must run sequentially over a single ruleset
	t.Run("dynamic updates", func(t *testing.T) {
		//nolint:paralleltest // subtests must run sequentially over a single ruleset
		t.Run("allowed port", func(t *testing.T) {
			require.NoError(t, config.SetAllowedPort(ctx, additionalPort, "*"))
			assert.Equal(t, enabledInputRules+portRules, ruleCount(inputChain), "input rules")

			require.NoError(t, config.RemoveAllowedPort(ctx, additionalPort))
			assert.Equal(t, enabledInputRules, ruleCount(inputChain), "input rules")
		})

		//nolint:paralleltest // subtests must run sequentially over a single ruleset
		t.Run("redirected port", func(t *testing.T) {
			require.NoError(t, config.RedirectPort(ctx, tunnelIntf, sourcePort, 0))
			assert.Equal(t, enabledInputRules-portRules, ruleCount(inputChain), "input rules")
			assert.Equal(t, enabledPreroutingRules-portRules, ruleCount(preroutingChain),
				"prerouting rules")

			require.NoError(t, config.RedirectPort(ctx, tunnelIntf, sourcePort, redirectedPort))
			assert.Equal(t, enabledInputRules, ruleCount(inputChain), "input rules")
			assert.Equal(t, enabledPreroutingRules, ruleCount(preroutingChain),
				"prerouting rules")
		})

		//nolint:paralleltest // subtests must run sequentially over a single ruleset
		t.Run("outbound subnet", func(t *testing.T) {
			require.NoError(t, config.SetOutboundSubnets(ctx, nil))
			assert.Equal(t, enabledOutputRules-outboundSubnets, ruleCount(outputChain), "output rules")

			require.NoError(t, config.SetOutboundSubnets(ctx,
				[]netip.Prefix{netip.MustParsePrefix(outboundSubnet)}))
			assert.Equal(t, enabledOutputRules, ruleCount(outputChain), "output rules")
		})

		//nolint:paralleltest // subtests must run sequentially over a single ruleset
		t.Run("VPN connection", func(t *testing.T) {
			// The first call adds the output rule for the tunnel interface,
			// which the enable sequence does not add, and replaces the output
			// rule for the previous VPN server.
			const tunnelInterfaceRules = 1
			require.NoError(t, config.SetVPNConnection(ctx, models.Connection{
				Type:     "openvpn",
				IP:       netip.MustParseAddr(updatedVpnIP),
				Port:     vpnPort,
				Protocol: "udp",
			}, tunnelIntf))
			assert.Equal(t, enabledOutputRules+tunnelInterfaceRules,
				ruleCount(outputChain), "output rules")

			require.NoError(t, config.SetVPNConnection(ctx, models.Connection{
				Type:     "openvpn",
				IP:       netip.MustParseAddr(vpnIP),
				Port:     vpnPort,
				Protocol: "udp",
			}, tunnelIntf))
			assert.Equal(t, enabledOutputRules+tunnelInterfaceRules,
				ruleCount(outputChain), "output rules")
		})
	})

	dumpRuleset(t, "after dynamic updates")
	require.NoError(t, config.SetEnabled(ctx, false))
	dumpRuleset(t, "after disable")
	assert.False(t, hasTable(t, conn, gluetunTable), "gluetun table left behind")
	assert.True(t, hasTable(t, conn, userTableName), "user table removed")
	userRules, err := conn.GetRules(userTable, userChain)
	require.NoError(t, err)
	assert.Len(t, userRules, 1, "user rules removed")

	// Enabling a second time must produce the exact same ruleset, without any
	// rule left behind by the first session.
	require.NoError(t, config.SetEnabled(ctx, true))
	t.Cleanup(func() { _ = config.SetEnabled(context.Background(), false) })
	assert.Equal(t, enabledInputRules, ruleCount(inputChain), "input rules")
	assert.Equal(t, enabledForwardRules, ruleCount(forwardChain), "forward rules")
	assert.Equal(t, enabledOutputRules, ruleCount(outputChain), "output rules")
	assert.Equal(t, enabledPreroutingRules, ruleCount(preroutingChain), "prerouting rules")
}

// dumpRuleset logs the ruleset with the nft command line tool, when the
// GLUETUN_NFT_DUMP environment variable is set to 1.
func dumpRuleset(t *testing.T, when string) {
	t.Helper()
	if os.Getenv("GLUETUN_NFT_DUMP") != "1" {
		return
	}
	output, err := exec.CommandContext(t.Context(), "nft", "list", "ruleset").CombinedOutput()
	t.Logf("%s:\n%s\n(err: %v)", when, output, err)
}

// newE2EConnection returns a connection to the nftables kernel interface,
// closed when the test ends.
func newE2EConnection(t *testing.T) *nftableslib.Conn {
	t.Helper()

	conn, err := nftableslib.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.CloseLasting() })
	return conn
}

// hasTable returns true if a table with the given name exists.
func hasTable(t *testing.T, conn *nftableslib.Conn, name string) bool {
	t.Helper()

	tables, err := conn.ListTables()
	require.NoError(t, err)
	for _, table := range tables {
		if table.Name == name {
			return true
		}
	}
	return false
}

// requireTable returns the table with the given name, and fails the test if it
// does not exist.
func requireTable(t *testing.T, conn *nftableslib.Conn, name string) *nftableslib.Table {
	t.Helper()

	tables, err := conn.ListTables()
	require.NoError(t, err)
	for _, table := range tables {
		if table.Name == name {
			return table
		}
	}
	t.Fatalf("table %s not found", name)
	return nil
}

// assertRulesIdentifyThemselves asserts every rule of the given chains carries
// the user data set by the nftables firewall backend. The kernel gives it back
// verbatim when the rules of a chain are dumped, and it is how a rule is found
// back to be removed, since the kernel normalizes the expressions of a rule.
// The value is printable ASCII, so that the nft command line tool leaves it
// alone rather than printing it as a rule comment.
func assertRulesIdentifyThemselves(t *testing.T, conn *nftableslib.Conn,
	table *nftableslib.Table, chains map[string]*nftableslib.Chain, chainNames []string,
) {
	t.Helper()

	const pattern = `^gluetun:v1:[A-Za-z0-9+/]{11}$`
	for _, chainName := range chainNames {
		rules, err := conn.GetRules(table, chains[chainName])
		require.NoError(t, err)
		for _, rule := range rules {
			assert.Regexp(t, pattern, string(rule.UserData),
				"rule %d of chain %s", rule.Handle, chainName)
		}
	}
}

// chainsOfTable returns the chains of the given table, by chain name.
func chainsOfTable(t *testing.T, conn *nftableslib.Conn,
	table *nftableslib.Table,
) map[string]*nftableslib.Chain {
	t.Helper()

	chains, err := conn.ListChains()
	require.NoError(t, err)

	chainsByName := make(map[string]*nftableslib.Chain)
	for _, chain := range chains {
		if chain.Table.Name == table.Name && chain.Table.Family == table.Family {
			chainsByName[chain.Name] = chain
		}
	}
	return chainsByName
}
