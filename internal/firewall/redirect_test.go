package firewall

import (
	"context"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Config_RedirectPort_no_deadlock(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)

	runner := NewMockCmdRunner(ctrl)
	const commandsCount = 8 // 4 iptables and 4 ip6tables
	runner.EXPECT().Run(gomock.Any()).Return("", nil).Times(commandsCount)
	logger := NewMockLogger(ctrl)
	logger.EXPECT().Debug(gomock.Any()).Times(commandsCount)

	config := &Config{
		runner:    runner,
		logger:    logger,
		ipTables:  "iptables",
		ip6Tables: "ip6tables",
		enabled:   true,
	}

	errCh := make(chan error)
	go func() {
		errCh <- config.RedirectPort(context.Background(), "tun0", 47918, 1550)
	}()

	select {
	case err := <-errCh:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "RedirectPort did not return")
	}
}
