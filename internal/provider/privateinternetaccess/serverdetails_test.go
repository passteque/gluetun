package privateinternetaccess

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Provider_setServerDetails(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		servers      []models.Server // nil if the servers data must not be read
		storageError error
		objects      utils.PortForwardObjects
		serverName   string
		hostname     string
		errMessage   string
	}{
		"already_set": {
			objects:    utils.PortForwardObjects{ServerName: "mine", Hostname: "mine.pvt.site"},
			serverName: "mine",
			hostname:   "mine.pvt.site",
		},
		"found_by_ip": {
			servers: []models.Server{
				{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
				{ServerName: "shared", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
			},
			objects:    utils.PortForwardObjects{ServerIP: netip.MustParseAddr("192.0.2.2")},
			serverName: "shared",
			hostname:   "second.pvt.site",
		},
		"found_by_name": {
			servers: []models.Server{
				{ServerName: "name", Hostname: "host.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.9"), ServerName: "name",
			},
			serverName: "name",
			hostname:   "host.pvt.site",
		},
		"hostname_set_and_name_found": {
			servers: []models.Server{
				{ServerName: "name", Hostname: "host.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.1"), Hostname: "mine.pvt.site",
			},
			serverName: "name",
			hostname:   "mine.pvt.site",
		},
		"hostname_not_found": {
			servers: []models.Server{{ServerName: "other", Hostname: "host.pvt.site"}},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.9"), ServerName: "new",
			},
			serverName: "new",
		},
		"server_name_not_found": {
			servers: []models.Server{{ServerName: "other", Hostname: "host.pvt.site"}},
			objects: utils.PortForwardObjects{ServerIP: netip.MustParseAddr("192.0.2.9")},
			errMessage: "server name is not set and cannot be found in the servers data, " +
				"set it with SERVER_NAMES",
		},
		"storage_error_with_server_name": {
			storageError: errors.New("no server found"),
			objects:      utils.PortForwardObjects{ServerName: "name"},
			serverName:   "name",
		},
		"storage_error_without_server_name": {
			storageError: errors.New("no server found"),
			errMessage:   "no server found",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			storage := NewMockStorage(ctrl)
			switch {
			case testCase.storageError != nil:
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return(nil, testCase.storageError)
			case testCase.servers != nil:
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return(testCase.servers, nil).Times(2)
			}
			provider := &Provider{storage: storage}
			objects := testCase.objects

			err := provider.setServerDetails(&objects)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, testCase.serverName, objects.ServerName)
			assert.Equal(t, testCase.hostname, objects.Hostname)
		})
	}
}
