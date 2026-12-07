package healthcheck

import (
	"context"
	"net/netip"
)

// echoer is abstracted from the icmp.Echoer implementation for tests.
type echoer interface {
	Reset()
	Echo(ctx context.Context, ip netip.Addr) error
}

// dnsChecker is abstracted from the dns.Client implementation for tests.
type dnsChecker interface {
	Check(ctx context.Context) error
}
