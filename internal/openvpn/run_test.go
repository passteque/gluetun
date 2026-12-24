package openvpn

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/openvpn"
	"github.com/stretchr/testify/assert"
)

type noopLogger struct{}

func (noopLogger) Debug(string) {}
func (noopLogger) Info(string)  {}
func (noopLogger) Warn(string)  {}
func (noopLogger) Error(string) {}

type testStarter struct {
	stdoutLines, stderrLines <-chan string
	waitError                <-chan error
}

func (s testStarter) Start(*exec.Cmd) (stdoutLines, stderrLines <-chan string,
	waitError <-chan error, startErr error,
) {
	return s.stdoutLines, s.stderrLines, s.waitError, nil
}

func Test_Runner_Run_canceledWithoutReadyReceiver(t *testing.T) {
	t.Parallel()

	stdoutLines := make(chan string)
	stderrLines := make(chan string)
	waitError := make(chan error, 1)
	starter := testStarter{
		stdoutLines: stdoutLines,
		stderrLines: stderrLines,
		waitError:   waitError,
	}
	runner := NewRunner(settings.OpenVPN{Version: openvpn.Openvpn27}, starter, noopLogger{})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error)
	ready := make(chan struct{}) // never received from
	go runner.Run(ctx, errCh, ready)

	stdoutLines <- "Initialization Sequence Completed"
	cancel()
	// Lines must still be read after the context is canceled,
	// for the Openvpn process to be able to exit.
	stdoutLines <- "stdout line"
	stderrLines <- "stderr line"
	close(stdoutLines)
	close(stderrLines)
	waitError <- context.Canceled

	const timeout = 5 * time.Second
	select {
	case err := <-errCh:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(timeout):
		t.Fatal("Run did not return after its context was canceled")
	}
}
