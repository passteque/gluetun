package dns

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Loop_updateFiles(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		blacklist   settings.DNSBlacklist
		makeLogger  func(ctrl *gomock.Controller) Logger
		listFetches uint32
	}{
		"no_block_list": {
			blacklist: settings.DNSBlacklist{
				BlockMalicious: new(false),
				BlockAds:       new(false),
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked").Times(2) // creation and update
				return logger
			},
		},
		"only_custom_blocked_ip": {
			blacklist: settings.DNSBlacklist{
				BlockMalicious: new(false),
				BlockAds:       new(false),
				AddBlockedIPs:  []netip.Addr{netip.MustParseAddr("1.2.3.4")},
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked") // filter creation
				logger.EXPECT().Debug("filter updated: 0 hostnames, 1 IPs, 0 IP prefixes blocked")
				return logger
			},
		},
		"malicious": {
			blacklist: settings.DNSBlacklist{
				BlockMalicious: new(true),
				BlockAds:       new(false),
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked") // filter creation
				logger.EXPECT().Info("downloading hostnames and IP block lists")
				logger.EXPECT().Debug("filter updated: 1 hostnames, 0 IPs, 0 IP prefixes blocked")
				return logger
			},
			listFetches: 2,
		},
		"ads": {
			blacklist: settings.DNSBlacklist{
				BlockMalicious: new(false),
				BlockAds:       new(true),
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked") // filter creation
				logger.EXPECT().Info("downloading hostnames and IP block lists")
				logger.EXPECT().Debug("filter updated: 1 hostnames, 0 IPs, 0 IP prefixes blocked")
				return logger
			},
			listFetches: 2,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			var listFetches atomic.Uint32
			client := &http.Client{
				Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					listFetches.Add(1)
					body := ""
					if strings.HasSuffix(request.URL.Path, "-hostnames.updated") {
						body = "blocked.example.com\n"
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				}),
			}

			dnsSettings := settings.DNS{Blacklist: testCase.blacklist}
			loop, err := NewLoop(dnsSettings, client, testCase.makeLogger(ctrl), nil, nil)
			require.NoError(t, err)

			err = loop.updateFiles(t.Context(), dnsSettings)

			require.NoError(t, err)
			assert.Equal(t, testCase.listFetches, listFetches.Load())
			assert.True(t, loop.listsLoaded.Load())
		})
	}
}
