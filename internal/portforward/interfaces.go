package portforward

import (
	"context"
	"net/netip"
	"os/exec"

	"github.com/qdm12/gluetun/internal/command"
)

type Service interface {
	Start(ctx context.Context) (runError <-chan error, err error)
	Stop() (err error)
	GetPortsForwarded() (ports []uint16)
	SetPortsForwarded(ctx context.Context, ports []uint16) (err error)
}

type Routing interface {
	VPNLocalGatewayIP(vpnInterface string) (gateway netip.Addr, err error)
	AssignedIP(interfaceName string, family uint8) (ip netip.Addr, err error)
}

type PortAllower interface {
	SetAllowedPort(ctx context.Context, port uint16, intf string) (err error)
	RemoveAllowedPort(ctx context.Context, port uint16, intf string) (err error)
	RedirectPort(ctx context.Context, intf string, sourcePort,
		destinationPort uint16) (err error)
}

// PublicIPRefresher fetches the public IP information of the VPN server again.
// It is notably used by ProtonVPN when the port forwarded changes, which is often
// the result of a change in public ip address.
type PublicIPRefresher interface {
	RunOnce(ctx context.Context) (err error)
}

type Logger interface {
	Debug(s string)
	Info(s string)
	Warn(s string)
	Error(s string)
	Errorf(format string, args ...any)
}

type Cmder interface {
	Start(cmd *exec.Cmd) (stdoutLines, stderrLines <-chan string,
		waitError <-chan error, startErr error)
	RunAndLog(ctx context.Context, commandString string, logger command.Logger) (err error)
}
