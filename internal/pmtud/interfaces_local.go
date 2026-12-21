package pmtud

import (
	"context"
	"net/netip"
	"time"
)

// icmpDiscoverer is abstracted from the icmp.PathMTUDiscover function for tests.
type icmpDiscoverer interface {
	PathMTUDiscover(ctx context.Context, ip netip.Addr, physicalLinkMTU uint32,
		tryTimeout time.Duration, logger Logger) (mtu uint32, err error)
}
