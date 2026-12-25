package natpmp

import (
	"context"
	"net/netip"
	"time"
)

type gatewayClient interface {
	ExternalAddress(ctx context.Context, gateway netip.Addr) (
		durationSinceStartOfEpoch time.Duration, externalIPv4Address netip.Addr, err error)
	AddPortMapping(ctx context.Context, gateway netip.Addr, protocol string,
		requestedInternalPort, requestedExternalPort uint16, lifetime time.Duration) (
		durationSinceStartOfEpoch time.Duration, assignedInternalPort, assignedExternalPort uint16,
		assignedLifetime time.Duration, err error)
	Close() (err error)
}

// timer is abstracted from [time.Timer] for tests.
type timer interface {
	C() <-chan time.Time
	Stop()
}
