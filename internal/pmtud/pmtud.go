package pmtud

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/qdm12/gluetun/internal/firewall/iptables"
	"github.com/qdm12/gluetun/internal/pmtud/constants"
	"github.com/qdm12/gluetun/internal/pmtud/icmp"
	"github.com/qdm12/gluetun/internal/pmtud/tcp"
)

// PathMTUDiscover discovers the maximum MTU using both ICMP and TCP.
// Multiple ICMP addresses and TCP addresses can be specified for redundancy.
// ICMP PMTUD is run first. If successful, the range of possible MTU values to
// check for TCP PMTUD is reduced to [maxMTU-150, maxMTU] where maxMTU is the
// maximum MTU found with ICMP PMTUD. Otherwise, TCP PMTUD is run with the
// whole range of possible MTU values up to the physical link MTU to check.
// If the physicalLinkMTU is zero, it defaults to 1500 which is the ethernet standard MTU.
// If the pingTimeout is zero, it defaults to 1 second.
// If the logger is nil, a no-op logger is used.
// It returns [ErrMTUNotFound] if the MTU could not be determined.
func PathMTUDiscover(ctx context.Context, icmpAddrs []netip.Addr, tcpAddrs []netip.AddrPort,
	physicalLinkMTU uint32, tryTimeout time.Duration, fw tcp.Firewall, logger Logger) (
	mtu uint32, err error,
) {
	if physicalLinkMTU == 0 {
		const ethernetStandardMTU = 1500
		physicalLinkMTU = ethernetStandardMTU
	}
	if tryTimeout == 0 {
		tryTimeout = time.Second
	}
	if logger == nil {
		logger = &noopLogger{}
	}

	// Try finding the MTU using ICMP
	maxPossibleMTU, icmpSuccess, err := discoverICMPMTU(ctx, icmpAdapter{}, icmpAddrs,
		physicalLinkMTU, tryTimeout, logger)
	if err != nil {
		return 0, err
	}

	minMTU := constants.MinIPv4MTU
	if tcpAddrs[0].Addr().Is6() {
		minMTU = constants.MinIPv6MTU
	}
	if icmpSuccess {
		const mtuMargin = 150
		minMTU = max(maxPossibleMTU-mtuMargin, minMTU)
	}
	mtu, err = tcp.PathMTUDiscover(ctx, tcpAddrs, minMTU, maxPossibleMTU, tryTimeout, fw, logger)
	if err != nil {
		missingMarkModule := errors.Is(err, iptables.ErrKernelModuleMissing) ||
			errors.Is(err, iptables.ErrMarkMatchModuleMissing)
		if missingMarkModule {
			logger.Debugf("aborting TCP path MTU discovery: %s", err)
			if icmpSuccess {
				return maxPossibleMTU, nil // only rely on ICMP PMTUD results
			}
		}
		if icmpSuccess {
			return 0, fmt.Errorf("PMTUD succeeded with ICMP but failed with TCP "+
				"- discarding ICMP obtained MTU %d", maxPossibleMTU)
		}
		return 0, errors.New("PMTUD failed with both ICMP and TCP")
	}
	logger.Debugf("TCP path MTU discovery found maximum valid MTU %d", mtu)
	return mtu, nil
}

// discoverICMPMTU runs ICMP path MTU discovery against each address until one
// succeeds, and returns the MTU it found. It returns false with the physical
// link MTU when ICMP cannot be used, so the TCP discovery runs against the
// whole MTU range. An error is only returned when a discovery failed in a way
// not related to ICMP being unavailable.
func discoverICMPMTU(ctx context.Context, discoverer icmpDiscoverer, icmpAddrs []netip.Addr,
	physicalLinkMTU uint32, tryTimeout time.Duration, logger Logger) (
	maxMTU uint32, ok bool, err error,
) {
	for _, icmpIP := range icmpAddrs {
		mtu, err := discoverer.PathMTUDiscover(ctx, icmpIP, physicalLinkMTU,
			tryTimeout, logger)
		switch {
		case err == nil:
			logger.Debugf("ICMP path MTU discovery against %s found maximum valid MTU %d", icmpIP, mtu)
			return mtu, true, nil
		case errors.Is(err, icmp.ErrOpenNotPermitted):
			// The raw socket cannot be opened at all, for instance because the container
			// lacks the NET_RAW capability. The other addresses need the same capability,
			// so they are not tried, and only a container restart can fix this.
			logger.Infof("%s; skipping ICMP path MTU discovery for all addresses", err)
			return physicalLinkMTU, false, nil
		case errors.Is(err, icmp.ErrSendNotPermitted):
			// The kernel refused to send the message, for instance while the output
			// firewall rules are reloaded when the tunnel comes up. The same socket
			// sends fine seconds later, so the next address is tried, and the refusal
			// is warned about since the ICMP results are lost for this run.
			logger.Warnf("ICMP path MTU discovery against %s failed: %s", icmpIP, err)
		case errors.Is(err, icmp.ErrMTUNotFound):
			logger.Debugf("ICMP path MTU discovery against %s failed: %s", icmpIP, err)
		default:
			return physicalLinkMTU, false, fmt.Errorf("ICMP path MTU discovery: %w", err)
		}
	}
	return physicalLinkMTU, false, nil
}

// icmpAdapter calls [icmp.PathMTUDiscover].
type icmpAdapter struct{}

func (icmpAdapter) PathMTUDiscover(ctx context.Context, ip netip.Addr,
	physicalLinkMTU uint32, tryTimeout time.Duration, logger Logger,
) (mtu uint32, err error) {
	return icmp.PathMTUDiscover(ctx, ip, physicalLinkMTU, tryTimeout, logger)
}
