package dns

import (
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/dns/v2/pkg/middlewares/filter/mapfilter"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Loop_updateFiles(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		blacklist     settings.DNSBlacklist
		makeLogger    func(ctrl *gomock.Controller) Logger
		requestedURLs []string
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
			requestedURLs: []string{
				"https://raw.githubusercontent.com/qdm12/files/master/malicious-hostnames.updated",
				"https://raw.githubusercontent.com/qdm12/files/master/malicious-ips.updated",
			},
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
			requestedURLs: []string{
				"https://raw.githubusercontent.com/qdm12/files/master/ads-hostnames.updated",
				"https://raw.githubusercontent.com/qdm12/files/master/ads-ips.updated",
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			var requestedURLsMutex sync.Mutex
			var requestedURLs []string
			client := &http.Client{
				Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					requestedURLsMutex.Lock()
					requestedURLs = append(requestedURLs, request.URL.String())
					requestedURLsMutex.Unlock()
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

			logger := testCase.makeLogger(ctrl)
			filter, err := mapfilter.New(mapfilter.Settings{
				Logger: buildFilterLogger(logger),
			})
			require.NoError(t, err)
			loop := &Loop{
				filter: filter,
				client: client,
				logger: logger,
			}

			err = loop.updateFiles(t.Context(), settings.DNS{Blacklist: testCase.blacklist})

			require.NoError(t, err)
			slices.Sort(requestedURLs)
			assert.Equal(t, testCase.requestedURLs, requestedURLs)
			assert.True(t, loop.listsLoaded.Load())
		})
	}
}

type roundTripFunc func(r *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
