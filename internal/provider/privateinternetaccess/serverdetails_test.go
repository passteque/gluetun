package privateinternetaccess

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
)

func Test_Provider_setServerDetailsAsNeeded(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeStorage func(ctrl *gomock.Controller) common.Storage
		objects     utils.PortForwardObjects
		expected    utils.PortForwardObjects
		errMessage  string
	}{
		"already_set": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				return NewMockStorage(ctrl)
			},
			objects:  utils.PortForwardObjects{ServerName: "mine", Hostname: "mine.pvt.site"},
			expected: utils.PortForwardObjects{ServerName: "mine", Hostname: "mine.pvt.site"},
		},
		"found_by_ip": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return([]models.Server{
						{ServerName: "shared", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
						{ServerName: "shared", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
					}, nil).Times(2)
				return storage
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.2"),
			},
			expected: utils.PortForwardObjects{
				ServerIP:   netip.MustParseAddr("192.0.2.2"),
				ServerName: "shared", Hostname: "second.pvt.site",
			},
		},
		"found_by_ip_preferring_server_name": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return([]models.Server{
						{ServerName: "first", Hostname: "first.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
						{ServerName: "second", Hostname: "second.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
					}, nil).Times(2)
				return storage
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.1"), ServerName: "second",
			},
			expected: utils.PortForwardObjects{
				ServerIP:   netip.MustParseAddr("192.0.2.1"),
				ServerName: "second", Hostname: "second.pvt.site",
			},
		},
		"found_by_ip_with_other_server_name": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return([]models.Server{
						{ServerName: "other", Hostname: "other.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
					}, nil).Times(2)
				return storage
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.1"), ServerName: "mine",
			},
			expected: utils.PortForwardObjects{
				ServerIP:   netip.MustParseAddr("192.0.2.1"),
				ServerName: "mine", Hostname: "other.pvt.site",
			},
		},
		"hostname_set_and_name_found": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return([]models.Server{
						{ServerName: "name", Hostname: "host.pvt.site", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
					}, nil).Times(2)
				return storage
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.1"), Hostname: "mine.pvt.site",
			},
			expected: utils.PortForwardObjects{
				ServerIP:   netip.MustParseAddr("192.0.2.1"),
				ServerName: "name", Hostname: "mine.pvt.site",
			},
		},
		"hostname_not_found": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return([]models.Server{
						{ServerName: "other", Hostname: "host.pvt.site"},
					}, nil).Times(2)
				return storage
			},
			objects: utils.PortForwardObjects{
				ServerIP: netip.MustParseAddr("192.0.2.9"), ServerName: "new",
			},
			expected: utils.PortForwardObjects{ServerIP: netip.MustParseAddr("192.0.2.9"), ServerName: "new"},
		},
		"server_name_not_found": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				// The servers data is read once for each of UDP and TCP.
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return([]models.Server{
						{ServerName: "other", Hostname: "host.pvt.site"},
					}, nil).Times(2)
				return storage
			},
			objects:  utils.PortForwardObjects{ServerIP: netip.MustParseAddr("192.0.2.9")},
			expected: utils.PortForwardObjects{ServerIP: netip.MustParseAddr("192.0.2.9")},
			errMessage: "server name is not set and cannot be found in the servers data, " +
				"set it with SERVER_NAMES: " +
				"no server found for IP address 192.0.2.9",
		},
		"storage_error_with_server_name": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return(nil, errors.New("no server found"))
				return storage
			},
			objects:  utils.PortForwardObjects{ServerName: "name"},
			expected: utils.PortForwardObjects{ServerName: "name"},
		},
		"storage_error_without_server_name": {
			makeStorage: func(ctrl *gomock.Controller) common.Storage {
				storage := NewMockStorage(ctrl)
				storage.EXPECT().FilterServers(providers.PrivateInternetAccess, gomock.Any()).
					Return(nil, errors.New("no server found"))
				return storage
			},
			expected: utils.PortForwardObjects{},
			errMessage: "server name is not set and cannot be found in the servers data, " +
				"set it with SERVER_NAMES: " +
				"filtering udp servers: no server found",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			provider := &Provider{storage: testCase.makeStorage(ctrl)}
			objects := testCase.objects

			err := provider.setServerDetailsAsNeeded(&objects)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.expected, objects)
		})
	}
}
