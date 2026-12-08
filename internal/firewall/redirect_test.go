package firewall

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"
)

func Test_Config_RedirectPort(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		existing portRedirections
	}{
		"zero_destination_port_without_existing_redirection": {},
		"zero_destination_port_with_existing_redirection": {
			existing: portRedirections{
				{interfaceName: "tun0", sourcePort: 1234, destinationPort: 8000},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			impl := NewMockfirewallImpl(ctrl)
			for _, redirection := range testCase.existing {
				const remove = true
				impl.EXPECT().RedirectPort(ctx, redirection.interfaceName,
					redirection.sourcePort, redirection.destinationPort, remove).Return(nil)
			}
			config := &Config{
				enabled:          true,
				impl:             impl,
				portRedirections: testCase.existing,
			}

			err := config.RedirectPort(ctx, "tun0", 1234, 0)

			require.NoError(t, err)
			assert.Empty(t, config.portRedirections)
		})
	}
}
