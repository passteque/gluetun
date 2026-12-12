package custom

import (
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Provider_GetConnection_hostname(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		hostnames []string
		hostname  string
	}{
		"not_set": {},
		"set":     {hostnames: []string{"host.pvt.site"}, hostname: "host.pvt.site"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var port uint16 = 1337
			selection := settings.ServerSelection{
				VPN:       vpn.Wireguard,
				Hostnames: testCase.hostnames,
				Wireguard: settings.WireguardSelection{EndpointPort: &port},
			}

			connection, err := New(nil).GetConnection(t.Context(), selection, false)

			require.NoError(t, err)
			assert.Equal(t, testCase.hostname, connection.Hostname)
		})
	}
}
