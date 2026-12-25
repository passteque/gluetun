package natpmp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/sys/unix"
)

func Test_Client_connectionFor(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		vpnInterface   string
		makeLogger     func(ctrl *gomock.Controller) Logger
		boundInterface string
	}{
		"vpn_interface": {
			vpnInterface: "lo",
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			boundInterface: "lo",
		},
		"vpn_interface_not_found": {
			vpnInterface: "doesnotexist",
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				const connectionsOpened = 2
				logger.EXPECT().Debug("NAT-PMP requests might not go through VPN interface doesnotexist: " +
					"cannot bind socket to network interface: no such device").Times(connectionsOpened)
				return logger
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			client := Client{
				vpnInterface: testCase.vpnInterface,
				logger:       testCase.makeLogger(ctrl),
				serverPort:   5351,
			}
			// The caller of connectionFor has to hold the mutex of the client.
			connectionFor := func(gateway netip.Addr) (connection *net.UDPConn, err error) {
				client.mutex.Lock()
				defer client.mutex.Unlock()
				return client.connectionFor(t.Context(), gateway)
			}

			gatewayAddress := netip.AddrFrom4([4]byte{127, 0, 0, 1})
			firstConnection, err := connectionFor(gatewayAddress)
			require.NoError(t, err)
			require.NotNil(t, firstConnection)
			assert.Equal(t, "127.0.0.1:5351", firstConnection.RemoteAddr().String())
			assert.Equal(t, testCase.boundInterface, getBoundInterface(t, firstConnection))

			secondConnection, err := connectionFor(gatewayAddress)
			require.NoError(t, err)
			assert.Same(t, firstConnection, secondConnection,
				"a new connection has been opened for the same gateway")

			otherGatewayAddress := netip.AddrFrom4([4]byte{127, 0, 0, 2})
			otherConnection, err := connectionFor(otherGatewayAddress)
			require.NoError(t, err)
			assert.NotSame(t, firstConnection, otherConnection,
				"the connection to the previous gateway has been reused")
			assert.Equal(t, testCase.boundInterface, getBoundInterface(t, otherConnection))

			_, err = firstConnection.Write([]byte{0, 0})
			assert.ErrorIs(t, err, net.ErrClosed,
				"the connection to the previous gateway has not been closed")

			err = client.Close()
			require.NoError(t, err)

			_, err = connectionFor(otherGatewayAddress)
			assert.ErrorContains(t, err, "client is closed")
		})
	}
}

func getBoundInterface(t *testing.T, connection *net.UDPConn) (interfaceName string) {
	t.Helper()

	rawConnection, err := connection.SyscallConn()
	require.NoError(t, err)
	var getErr error
	err = rawConnection.Control(func(fd uintptr) {
		interfaceName, getErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	})
	require.NoError(t, err)
	require.NoError(t, getErr)
	return interfaceName
}
