package dns

import "context"

type PortRedirector interface {
	RedirectPort(ctx context.Context, intf string, sourcePort,
		destinationPort uint16) (err error)
}
