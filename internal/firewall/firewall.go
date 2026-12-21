package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	"github.com/qdm12/gluetun/internal/firewall/iptables"
	"github.com/qdm12/gluetun/internal/firewall/nftables"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/routing"
)

type Config struct {
	runner        CmdRunner
	netlinker     Netlinker
	logger        Logger
	defaultRoutes []routing.DefaultRoute
	localNetworks []routing.LocalNetwork

	// Fixed
	impl            firewallImpl
	customRulesPath string

	// State
	enabled           bool
	restore           func(context.Context)
	vpnConnection     models.Connection
	vpnIntf           string
	outboundSubnets   []netip.Prefix
	allowedInputPorts map[uint16]map[string]struct{} // port to interfaces set mapping
	portRedirections  portRedirections
	stateMutex        sync.Mutex
}

// NewConfig creates a new Config instance, using the firewall implementation
// identified by implementation. It returns an error if the implementation is
// unknown, or not available. See [iptables.New] for the meaning of
// lockFilePath, which is empty for a program owning the ruleset.
func NewConfig(ctx context.Context, implementation string,
	logger, iptablesLogger Logger, runner CmdRunner, netlinker Netlinker,
	defaultRoutes []routing.DefaultRoute, localNetworks []routing.LocalNetwork,
	lockFilePath string,
) (config *Config, err error) {
	// Accepted values of implementation, matching the FIREWALL_IMPLEMENTATION
	// setting validated by the settings package.
	const (
		implementationAuto     = "auto"
		implementationIptables = "iptables"
		implementationNftables = "nftables"
	)

	var (
		impl            firewallImpl
		customRulesPath string
	)
	// TODO after the v3.42 release, auto uses nftables when [nftables.IsSupported] is true.
	switch implementation {
	case implementationAuto, implementationIptables:
		impl, err = iptables.New(ctx, runner, iptablesLogger, lockFilePath)
		if err != nil {
			return nil, fmt.Errorf("creating iptables firewall: %w", err)
		}
		customRulesPath = "/iptables/post-rules.txt"
	case implementationNftables:
		impl = nftables.New(runner, logger)
		customRulesPath = "/gluetun/firewall/nftables/post-rules.txt"
	default:
		return nil, fmt.Errorf("unknown firewall implementation: %s", implementation)
	}

	return &Config{
		runner:            runner,
		netlinker:         netlinker,
		logger:            logger,
		allowedInputPorts: make(map[uint16]map[string]struct{}),
		// Obtained from routing
		defaultRoutes:   defaultRoutes,
		localNetworks:   localNetworks,
		impl:            impl,
		customRulesPath: customRulesPath,
	}, nil
}
