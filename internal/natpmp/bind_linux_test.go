package natpmp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func assertBoundInterface(t *testing.T, connection *net.UDPConn, expectedInterface string) {
	t.Helper()

	rawConnection, err := connection.SyscallConn()
	require.NoError(t, err)

	var boundInterface string
	var getErr error
	err = rawConnection.Control(func(fd uintptr) {
		boundInterface, getErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	})
	require.NoError(t, err)
	require.NoError(t, getErr)
	assert.Equal(t, expectedInterface, boundInterface)
}
