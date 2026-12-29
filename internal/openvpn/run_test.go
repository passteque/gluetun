package openvpn

import (
	"context"
	"os/exec"
	"slices"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/openvpn"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Runner_Run(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// stdoutLine is written before the context is canceled.
		stdoutLine string
		// canceledStdoutLine and canceledStderrLine are written after the context is
		// canceled, and must be read for the Openvpn process to be able to exit.
		canceledStdoutLine string
		canceledStderrLine string
		waitErr            error
		errWrapped         error
	}{
		"canceled_with_ready_ignored": {
			stdoutLine:         "Initialization Sequence Completed",
			canceledStdoutLine: "stdout line",
			canceledStderrLine: "stderr line",
			waitErr:            context.Canceled,
			errWrapped:         context.Canceled,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			stdoutLines := make(chan string)
			stderrLines := make(chan string)
			waitError := make(chan error)
			starter := NewMockCmdStarter(ctrl)
			expectedArgs := []string{binOpenvpn27, "--config", configPath}
			starter.EXPECT().Start(gomock.Cond(func(cmd *exec.Cmd) bool {
				return slices.Equal(cmd.Args, expectedArgs)
			})).Return(stdoutLines, stderrLines, waitError, nil)

			logger := NewMockLogger(ctrl)
			for _, line := range []string{testCase.stdoutLine, testCase.canceledStdoutLine} {
				logged, _ := processLogLine(line)
				logger.EXPECT().Info(logged)
			}
			logged, _ := processLogLine(testCase.canceledStderrLine)
			logger.EXPECT().Error(logged)

			runner := &Runner{
				settings: settings.OpenVPN{Version: openvpn.Openvpn27},
				starter:  starter,
				logger:   logger,
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			errCh := make(chan error)
			ready := make(chan struct{}) // never received from
			go runner.Run(ctx, errCh, ready)

			stdoutLines <- testCase.stdoutLine
			cancel()
			stdoutLines <- testCase.canceledStdoutLine
			stderrLines <- testCase.canceledStderrLine
			close(stdoutLines)
			close(stderrLines)
			waitError <- testCase.waitErr

			err := <-errCh
			assert.ErrorIs(t, err, testCase.errWrapped)
		})
	}
}
