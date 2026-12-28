package dns

import (
	"context"
	"net/netip"
)

type dnsServer interface {
	Start(ctx context.Context) (runError <-chan error, startErr error)
	Stop() error
	ListeningAddress() (address netip.AddrPort, err error)
}
