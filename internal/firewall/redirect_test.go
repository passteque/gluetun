package firewall

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testRedirectImpl struct {
	firewallImpl

	calls []string
}

func (i *testRedirectImpl) RedirectPort(_ context.Context, intf string,
	sourcePort, destinationPort uint16, remove bool,
) error {
	i.calls = append(i.calls, fmt.Sprintf("%s %d->%d remove=%t",
		intf, sourcePort, destinationPort, remove))
	return nil
}

func Test_Config_RedirectPort_zeroDestinationPort(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		existing      portRedirections
		expectedCalls []string
	}{
		"no_existing_redirection": {},
		"existing_redirection": {
			existing: portRedirections{
				{interfaceName: "tun0", sourcePort: 1234, destinationPort: 8000},
			},
			expectedCalls: []string{"tun0 1234->8000 remove=true"},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			impl := &testRedirectImpl{}
			config := &Config{
				enabled:          true,
				impl:             impl,
				portRedirections: testCase.existing,
			}

			err := config.RedirectPort(context.Background(), "tun0", 1234, 0)

			require.NoError(t, err)
			assert.Equal(t, testCase.expectedCalls, impl.calls)
			assert.Empty(t, config.portRedirections)
		})
	}
}
