package openvpn

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_versionError(t *testing.T) {
	t.Parallel()

	deadlineCtx, cancelDeadline := context.WithTimeout(t.Context(), time.Millisecond)
	t.Cleanup(cancelDeadline)
	<-deadlineCtx.Done()
	canceledCtx, cancelCanceled := context.WithCancel(t.Context())
	t.Cleanup(cancelCanceled)
	cancelCanceled()

	const truncatedOutputLength = 128
	signaledErr := runSelfKilledProcessError(t)
	exitStatusErr := runExitStatusProcessError(t)
	startErr := errors.New("executable file not found in $PATH")

	testCases := map[string]struct {
		ctx     context.Context
		elapsed time.Duration
		output  string
		runErr  error

		expectedErrorContains []string
	}{
		"killed_by_version_check_timeout": {
			ctx:     deadlineCtx,
			elapsed: 5*time.Second + time.Millisecond,
			runErr:  signaledErr,
			expectedErrorContains: []string{
				"signal: killed",
				"gluetun killed it when the version check timed out",
			},
		},
		"killed_by_shutdown": {
			ctx:     canceledCtx,
			elapsed: 4 * time.Millisecond,
			runErr:  signaledErr,
			expectedErrorContains: []string{
				"signal: killed",
				"gluetun killed it because it is shutting down",
			},
		},
		"killed_by_external_actor": {
			ctx:     t.Context(),
			elapsed: 3 * time.Millisecond,
			runErr:  signaledErr,
			expectedErrorContains: []string{
				"signal: killed",
				"an external actor killed it",
				"out-of-memory kill",
			},
		},
		"exit_code": {
			ctx:     t.Context(),
			elapsed: 2 * time.Millisecond,
			runErr:  exitStatusErr,
			expectedErrorContains: []string{
				"exit status 2",
			},
		},
		"exit_code_when_context_is_done": {
			ctx:     deadlineCtx,
			elapsed: 2 * time.Millisecond,
			runErr:  exitStatusErr,
			expectedErrorContains: []string{
				"exit status 2",
			},
		},
		"start_failure": {
			ctx:     t.Context(),
			elapsed: time.Microsecond,
			runErr:  startErr,
			expectedErrorContains: []string{
				"executable file not found in $PATH",
			},
		},
		"partial_output": {
			ctx:     t.Context(),
			elapsed: 3 * time.Millisecond,
			output:  "OpenVPN 2.7.0 x86_64",
			runErr:  signaledErr,
			expectedErrorContains: []string{
				`output: "OpenVPN 2.7.0 x86_64"`,
			},
		},
		"long_output_is_truncated": {
			ctx:     t.Context(),
			elapsed: 3 * time.Millisecond,
			output:  strings.Repeat("a", truncatedOutputLength+100),
			runErr:  signaledErr,
			expectedErrorContains: []string{
				strings.Repeat("a", truncatedOutputLength) + `..."`,
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			err := versionError(testCase.ctx, "openvpn2.7", testCase.elapsed,
				testCase.output, testCase.runErr)

			require.Error(t, err)
			assert.ErrorIs(t, err, testCase.runErr)
			for _, expected := range testCase.expectedErrorContains {
				assert.ErrorContains(t, err, expected)
			}
			elapsedText := testCase.elapsed.Truncate(time.Millisecond).String()
			assert.Contains(t, err.Error(),
				"openvpn2.7 --version failed after "+elapsedText+": ")
		})
	}
}

func runSelfKilledProcessError(t *testing.T) (err error) {
	t.Helper()

	err = exec.CommandContext(t.Context(), "sh", "-c", "kill -9 $$").Run()
	require.Error(t, err)
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.False(t, exitErr.Exited())
	return err
}

func runExitStatusProcessError(t *testing.T) (err error) {
	t.Helper()

	err = exec.CommandContext(t.Context(), "sh", "-c", "exit 2").Run()
	require.Error(t, err)
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.True(t, exitErr.Exited())
	return err
}
