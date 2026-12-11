package custom

import (
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

func Test_setPIAPortForwardNames(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		selection  settings.ServerSelection
		serverName string
		hostname   string
	}{
		"empty": {},
		"name_only": {
			selection: settings.ServerSelection{
				Names: []string{"Server-12704-0a"},
			},
			serverName: "Server-12704-0a",
			hostname:   "Server-12704-0a",
		},
		"name_and_hostname": {
			selection: settings.ServerSelection{
				Names:     []string{"Server-12704-0a"},
				Hostnames: []string{"ca-ontario-so.pvt.site"},
			},
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var connection models.Connection
			setPIAPortForwardNames(&connection, testCase.selection)

			assert.Equal(t, testCase.serverName, connection.ServerName)
			assert.Equal(t, testCase.hostname, connection.Hostname)
		})
	}
}
