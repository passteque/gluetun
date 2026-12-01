//go:build integration

package settings

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings/helpers"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/provider/privateinternetaccess/presets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_OpenVPNSelection_validate_piaPorts checks PIA allows every port it
// advertises in the groups of their servers API, as a custom endpoint port.
// Legacy ports are allowed on top of the API ports, for users with servers
// data not updated yet.
func Test_OpenVPNSelection_validate_piaPorts(t *testing.T) {
	t.Parallel()

	groups := fetchAPIPortGroups(t)

	for _, port := range groups.TCP {
		err := newPIASelection(constants.TCP, port).validate(providers.PrivateInternetAccess)
		assert.NoError(t, err, "tcp port %d is not allowed by gluetun", port)
	}

	for _, port := range groups.UDP {
		err := newPIASelection(constants.UDP, port).validate(providers.PrivateInternetAccess)
		assert.NoError(t, err, "udp port %d is not allowed by gluetun", port)
	}
}

// Test_OpenVPNSelection_validate_unknownPiaPort checks a port absent from the
// API groups is rejected for PIA.
func Test_OpenVPNSelection_validate_unknownPiaPort(t *testing.T) {
	t.Parallel()

	groups := fetchAPIPortGroups(t)

	const port uint16 = 65535
	require.False(t, helpers.IsOneOf(port, groups.TCP...),
		"tcp port %d is served by PIA", port)
	require.False(t, helpers.IsOneOf(port, groups.UDP...),
		"udp port %d is served by PIA", port)

	err := newPIASelection(constants.TCP, port).validate(providers.PrivateInternetAccess)
	assert.ErrorContains(t, err, "custom endpoint port is not allowed")
}

func newPIASelection(protocol string, port uint16) OpenVPNSelection {
	return OpenVPNSelection{
		ConfFile:     new(""),
		Protocol:     protocol,
		CustomPort:   new(port),
		PIAEncPreset: new(presets.Strong),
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
