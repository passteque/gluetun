package openvpn

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"

	"github.com/qdm12/gluetun/internal/constants/openvpn"
)

var ErrVersionUnknown = errors.New("OpenVPN version is unknown")

const (
	binOpenvpn25 = "openvpn2.5"
	binOpenvpn26 = "openvpn2.6"
)

func start(ctx context.Context, starter CmdStarter, version string, flags []string) (
	stdoutLines, stderrLines <-chan string, waitError <-chan error, err error,
) {
	var bin string
	switch version {
	case openvpn.Openvpn25:
		bin = binOpenvpn25
	case openvpn.Openvpn26:
		bin = binOpenvpn26
	default:
		return nil, nil, nil, fmt.Errorf("%w: %s", ErrVersionUnknown, version)
	}

	args := make([]string, 0, 2+len(flags)) //nolint:mnd
	args = append(args, "--config", configPath)
	args = append(args, flags...)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	setCmdCancel(cmd)

	return starter.Start(cmd)
}

// setCmdCancel makes the command receive SIGTERM when its context is done,
// instead of SIGKILL, for OpenVPN to notify the server it is disconnecting,
// see the option explicit-exit-notify. Otherwise the server keeps the session
// until it times out, and it counts towards the connections limit of the account.
func setCmdCancel(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	// OpenVPN exits one to two seconds after sending its exit notification.
	const killDelay = 3 * time.Second
	cmd.WaitDelay = killDelay
}
