package dns

import (
	"context"
	"net/netip"
	"time"
)

type dnsServer interface {
	Start(ctx context.Context) (runError <-chan error, startErr error)
	Stop() error
	ListeningAddress() (address netip.AddrPort, err error)
}

// timer is abstracted from [time.Timer] for tests.
type timer interface {
	C() <-chan time.Time
	Stop()
}
