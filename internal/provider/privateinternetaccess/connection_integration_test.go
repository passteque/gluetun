//go:build integration

package privateinternetaccess

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/provider/privateinternetaccess/presets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_connectionDefaults verifies the default ports of each encryption preset
// against the ports PIA advertises in the groups of their servers API.
func Test_connectionDefaults(t *testing.T) {
	t.Parallel()

	groups := fetchAPIPortGroups(t)

	testCases := map[string]struct {
		encPreset string
		// served tells if PIA serves the ports of the preset or not.
		served bool
	}{
		"strong_preset": {
			encPreset: presets.Strong,
			served:    true,
		},
		// The normal preset targets the retired *.privacy.network estate,
		// with UDP 1198 and TCP 502, which are absent from the API groups.
		"normal_preset": {
			encPreset: presets.Normal,
			served:    false,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			defaults := connectionDefaults(testCase.encPreset)

			if !testCase.served {
				assert.NotContains(t, groups.UDP, defaults.OpenVPNUDPPort,
					"default udp port is not served by PIA")
				assert.NotContains(t, groups.TCP, defaults.OpenVPNTCPPort,
					"default tcp port is not served by PIA")
				return
			}

			assert.Contains(t, groups.UDP, defaults.OpenVPNUDPPort,
				"default udp port is not served by PIA")
			assert.Contains(t, groups.TCP, defaults.OpenVPNTCPPort,
				"default tcp port is not served by PIA")
		})
	}
}

type apiPortGroups struct {
	UDP []uint16
	TCP []uint16
}

func fetchAPIPortGroups(t *testing.T) (groups apiPortGroups) {
	t.Helper()

	ctx := t.Context()

	const url = "https://serverlist.piaservers.net/vpninfo/servers/v7"
	const requestTimeout = 10 * time.Second
	if deadline, ok := t.Deadline(); ok {
		require.GreaterOrEqual(t, time.Until(deadline), requestTimeout,
			"not enough time remaining for the API request, need %s", requestTimeout)
	}

	client := &http.Client{Timeout: requestTimeout}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	require.NoError(t, err)

	response, err := client.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	require.Equal(t, http.StatusOK, response.StatusCode)

	b, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	// The JSON payload is a single line, followed by a key/signature line.
	i := bytes.IndexRune(b, '\n')
	require.NotEqual(t, -1, i, "no newline found in API response")
	b = b[:i]

	var data struct {
		Groups struct {
			UDP []struct {
				Name  string   `json:"name"`
				Ports []uint16 `json:"ports"`
			} `json:"ovpnudp"`
			TCP []struct {
				Name  string   `json:"name"`
				Ports []uint16 `json:"ports"`
			} `json:"ovpntcp"`
		} `json:"groups"`
	}
	err = json.Unmarshal(b, &data)
	require.NoError(t, err)

	require.Len(t, data.Groups.UDP, 1)
	require.Len(t, data.Groups.TCP, 1)
	require.NotEmpty(t, data.Groups.UDP[0].Ports)
	require.NotEmpty(t, data.Groups.TCP[0].Ports)

	return apiPortGroups{
		UDP: data.Groups.UDP[0].Ports,
		TCP: data.Groups.TCP[0].Ports,
	}
}
