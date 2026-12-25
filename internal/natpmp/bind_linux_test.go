package natpmp

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func Test_Client_connectionFor_vpnInterface(t *testing.T) {
	t.Parallel()

	gateway := netip.AddrFrom4([4]byte{127, 0, 0, 1})

	t.Run("bound_to_interface", func(t *testing.T) {
		t.Parallel()

		const loopbackInterface = "lo"
		client := New(loopbackInterface)
		t.Cleanup(func() { _ = client.Close() })
		client.mutex.Lock()
		defer client.mutex.Unlock()

		connection, err := client.connectionFor(t.Context(), gateway)
		require.NoError(t, err)

		rawConnection, err := connection.SyscallConn()
		require.NoError(t, err)
		var boundInterface string
		var getErr error
		err = rawConnection.Control(func(fd uintptr) {
			boundInterface, getErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		})
		require.NoError(t, err)
		require.NoError(t, getErr)
		assert.Equal(t, loopbackInterface, boundInterface)
	})

	t.Run("interface_not_found", func(t *testing.T) {
		t.Parallel()

		client := New("doesnotexist")
		client.mutex.Lock()
		defer client.mutex.Unlock()

		_, err := client.connectionFor(t.Context(), gateway)
		assert.ErrorIs(t, err, unix.ENODEV)
	})
}
