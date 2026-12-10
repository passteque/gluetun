package custom

import (
	"errors"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type storageStub struct {
	servers []models.Server
	err     error
}

func (s storageStub) GetFilterChoices(string) models.FilterChoices {
	return models.FilterChoices{}
}

func (s storageStub) FilterServers(string, settings.ServerSelection) ([]models.Server, error) {
	return s.servers, s.err
}

func Test_Provider_GetConnection_hostname(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		names     []string
		hostnames []string
		storage   storageStub
		hostname  string
	}{
		"none": {},
		"set_by_user": {
			names:     []string{"name"},
			hostnames: []string{"user-host"},
			storage:   storageStub{servers: []models.Server{{Hostname: "data-host"}}},
			hostname:  "user-host",
		},
		"found_in_servers_data": {
			names:    []string{"name"},
			storage:  storageStub{servers: []models.Server{{Hostname: "data-host"}}},
			hostname: "data-host",
		},
		"not_in_servers_data": {
			names:   []string{"name"},
			storage: storageStub{err: errors.New("no server found")},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var port uint16 = 1337
			selection := settings.ServerSelection{
				VPN:       vpn.Wireguard,
				Names:     testCase.names,
				Hostnames: testCase.hostnames,
				Wireguard: settings.WireguardSelection{EndpointPort: &port},
			}
			provider := New(testCase.storage, nil)

			connection, err := provider.GetConnection(t.Context(), selection, false)

			require.NoError(t, err)
			assert.Equal(t, testCase.hostname, connection.Hostname)
		})
	}
}
