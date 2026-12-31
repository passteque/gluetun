package firewall

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Config_RemoveAllowedPort(t *testing.T) {
	t.Parallel()

	for name, enabled := range map[string]bool{"enabled": true, "disabled": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			const port = uint16(8080)
			ctrl := gomock.NewController(t)
			impl := NewMockfirewallImpl(ctrl)
			if enabled {
				impl.EXPECT().AcceptInputToPort(ctx, "tun0", port, true).Return(nil)
				impl.EXPECT().AcceptInputToPort(ctx, "eth0", port, true).Return(nil)
			}
			config := &Config{
				enabled: enabled,
				logger:  &testLogger{},
				impl:    impl,
				allowedInputPorts: map[uint16]map[string]struct{}{
					port: {"tun0": {}, "eth0": {}},
				},
			}

			require.NoError(t, config.RemoveAllowedPort(ctx, port, "tun0"))
			assert.Equal(t, map[string]struct{}{"eth0": {}}, config.allowedInputPorts[port])
			require.NoError(t, config.RemoveAllowedPort(ctx, port, "eth0"))
			assert.NotContains(t, config.allowedInputPorts, port)
		})
	}
}
