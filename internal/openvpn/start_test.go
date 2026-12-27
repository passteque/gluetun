package openvpn

import (
	"bufio"
	"context"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_setCmdCancel(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		script         string
		expectedOutput string
	}{
		"exits_by_itself": {
			script:         "trap 'echo exiting; exit 0' TERM; echo ready; while true; do sleep 0.01; done",
			expectedOutput: "exiting",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "-c", testCase.script) //nolint:gosec
			setCmdCancel(cmd)
			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)
			err = cmd.Start()
			require.NoError(t, err)
			scanner := bufio.NewScanner(stdout)
			require.True(t, scanner.Scan())
			require.Equal(t, "ready", scanner.Text())

			cancel()

			scanner.Scan()
			assert.Equal(t, testCase.expectedOutput, scanner.Text())
			err = cmd.Wait()
			assert.ErrorIs(t, err, context.Canceled)
		})
	}
}
