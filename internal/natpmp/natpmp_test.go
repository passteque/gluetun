package natpmp

import (
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_New(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	logger := NewMockLogger(ctrl)

	expectedClient := &Client{
		vpnInterface:              "tun0",
		logger:                    logger,
		serverPort:                5351,
		initialConnectionDuration: 250 * time.Millisecond,
		maxRetries:                9,
	}
	client := New("tun0", logger)
	assert.Equal(t, expectedClient, client)
}

func Test_Client_connectionFor(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		vpnInterface   string
		makeLogger     func(ctrl *gomock.Controller) *MockLogger
		boundInterface string
	}{
		"no_vpn_interface": {
			makeLogger: func(_ *gomock.Controller) *MockLogger {
				return nil
			},
		},
		"vpn_interface": {
			vpnInterface: "lo",
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				if runtime.GOOS == "linux" {
					return nil
				}
				logger := NewMockLogger(ctrl)
				const connectionsOpened = 2
				logger.EXPECT().Warn("binding to VPN interface lo failed: " +
					"not supported on this platform").Times(connectionsOpened)
				return logger
			},
			boundInterface: "lo",
		},
		"vpn_interface_not_found": {
			vpnInterface: "doesnotexist",
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				reason := "not supported on this platform"
				if runtime.GOOS == "linux" {
					reason = "binding socket to interface: no such device"
				}
				logger := NewMockLogger(ctrl)
				const connectionsOpened = 2
				logger.EXPECT().Warn("binding to VPN interface doesnotexist failed: " +
					reason).Times(connectionsOpened)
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
			assertBoundInterface(t, firstConnection, testCase.boundInterface)

			secondConnection, err := connectionFor(gatewayAddress)
			require.NoError(t, err)
			assert.Same(t, firstConnection, secondConnection,
				"a new connection has been opened for the same gateway")

			otherGatewayAddress := netip.AddrFrom4([4]byte{127, 0, 0, 2})
			otherConnection, err := connectionFor(otherGatewayAddress)
			require.NoError(t, err)
			assert.NotSame(t, firstConnection, otherConnection,
				"the connection to the previous gateway has been reused")
			assertBoundInterface(t, otherConnection, testCase.boundInterface)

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

func Test_Client_Close(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		openConnection bool
		closeTwice     bool
	}{
		"without_any_connection": {},
		"with_connection": {
			openConnection: true,
		},
		"twice": {
			openConnection: true,
			closeTwice:     true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := Client{serverPort: 5351}

			if testCase.openConnection {
				client.mutex.Lock()
				_, err := client.connectionFor(t.Context(), netip.AddrFrom4([4]byte{127, 0, 0, 1}))
				client.mutex.Unlock()
				require.NoError(t, err)
			}

			if testCase.closeTwice {
				assert.NoError(t, client.Close())
			}
			assert.NoError(t, client.Close())

			client.mutex.Lock()
			defer client.mutex.Unlock()
			assert.Nil(t, client.connection)
		})
	}
}
