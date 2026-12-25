package natpmp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_New(t *testing.T) {
	t.Parallel()

	expectedClient := &Client{
		vpnInterface:              "tun0",
		serverPort:                5351,
		initialConnectionDuration: 250 * time.Millisecond,
		maxRetries:                9,
	}
	client := New("tun0", nil)
	assert.Equal(t, expectedClient, client)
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

			client := Client{serverPort: 5351, logger: noopLogger{}}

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
