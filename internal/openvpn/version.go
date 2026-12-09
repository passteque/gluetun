package openvpn

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func (c *Configurator) Version25(ctx context.Context) (version string, err error) {
	return c.version(ctx, binOpenvpn25)
}

func (c *Configurator) Version27(ctx context.Context) (version string, err error) {
	return c.version(ctx, binOpenvpn27)
}

func (c *Configurator) version(ctx context.Context, binName string) (version string, err error) {
	startedAt := time.Now()
	cmd := exec.CommandContext(ctx, binName, "--version")
	output, err := c.cmder.Run(cmd)
	if err != nil && err.Error() != "exit status 1" {
		return "", versionError(ctx, binName, time.Since(startedAt), output, err)
	}
	firstLine := strings.Split(output, "\n")[0]
	words := strings.Fields(firstLine)
	const minWords = 2
	if len(words) < minWords {
		return "", fmt.Errorf("version output is too short: %s", firstLine)
	}
	return words[1], nil
}

// versionError explains how the `openvpn --version` command terminated.
// The raw error alone, for example `signal: killed`, does not tell whether
// gluetun killed the process with its context or whether an external actor,
// like the Linux out-of-memory killer, killed it.
// The elapsed duration is part of the message because the version check
// timeout is shared between the Alpine, OpenVPN and firewall queries: an
// elapsed time lower than the timeout means the timeout was consumed by a
// previous query.
func versionError(ctx context.Context, binName string, elapsed time.Duration,
	output string, runErr error,
) error {
	const maxOutputLength = 128
	explanation := ""
	if terminatedBySignal(runErr) {
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			explanation = " - gluetun killed it when the version check timed out," +
				" a timeout shared with the Alpine and firewall checks"
		case errors.Is(ctx.Err(), context.Canceled):
			explanation = " - gluetun killed it because it is shutting down"
		default:
			explanation = " - an external actor killed it, since gluetun was still running it." +
				" Check the host kernel log for an out-of-memory kill, and for any kill or pkill" +
				" command run from the host targeting openvpn"
		}
	}
	outputPart := ""
	if output != "" {
		if len(output) > maxOutputLength {
			output = output[:maxOutputLength] + "..."
		}
		outputPart = "; output: " + strconv.Quote(output)
	}
	return fmt.Errorf("%s --version failed after %s: %w%s%s",
		binName, elapsed.Truncate(time.Millisecond), runErr, explanation, outputPart)
}

// terminatedBySignal reports whether the command was terminated by a signal,
// for example SIGKILL, rather than exiting on its own with a status code.
func terminatedBySignal(runErr error) bool {
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) || exitErr.ProcessState == nil {
		return false
	}
	return !exitErr.Exited()
}
