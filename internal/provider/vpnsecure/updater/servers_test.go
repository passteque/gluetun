package updater

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/updater/resolver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Updater_FetchServers(t *testing.T) {
	t.Parallel()

	addrCA0 := netip.MustParseAddr("142.111.222.100")
	addrCA1 := netip.MustParseAddr("142.111.222.101")
	addrAU := netip.MustParseAddr("139.99.111.100")

	locationsHTML := locationHTML(`
		<li class="loc" data-cc="ca">
			<div class="loc-top"><h3>Canada</h3><span class="n">2 servers</span></div>
			<p class="loc-cities"><b>Cities:</b> Montreal, Toronto</p>
		</li>
		<li class="loc" data-cc="au">
			<div class="loc-top"><h3>Australia</h3><span class="n">1 server</span></div>
			<p class="loc-cities"><b>City:</b> Sydney</p>
		</li>`)

	testCases := map[string]struct {
		minServers      int
		hostToIPs       map[string][]netip.Addr
		resolveWarnings []string
		resolveErr      error
		servers         []models.Server
		errIs           error
		errMessage      string
	}{
		"success": {
			minServers: 3,
			hostToIPs: map[string][]netip.Addr{
				"ca1.isponeder.com": {addrCA0},
				"ca2.isponeder.com": {addrCA1},
				"au1.isponeder.com": {addrAU},
			},
			resolveWarnings: []string{"this is a warning"},
			servers: []models.Server{
				{
					Country:  "Australia",
					City:     "Sydney",
					Hostname: "au1.isponeder.com",
					IPs:      []netip.Addr{addrAU},
					VPN:      vpn.OpenVPN,
					TCP:      true,
					UDP:      true,
				},
				{
					Country:  "Canada",
					Hostname: "ca1.isponeder.com",
					IPs:      []netip.Addr{addrCA0},
					VPN:      vpn.OpenVPN,
					TCP:      true,
					UDP:      true,
				},
				{
					Country:  "Canada",
					Hostname: "ca2.isponeder.com",
					IPs:      []netip.Addr{addrCA1},
					VPN:      vpn.OpenVPN,
					TCP:      true,
					UDP:      true,
				},
			},
		},
		"not_enough_servers_listed": {
			minServers: 4,
			errIs:      common.ErrNotEnoughServers,
			errMessage: "not enough servers found: 3 servers found and expected at least 4",
		},
		"not_enough_servers_resolved": {
			minServers: 2,
			hostToIPs:  map[string][]netip.Addr{"ca1.isponeder.com": {addrCA0}},
			errIs:      common.ErrNotEnoughServers,
			errMessage: "not enough servers found: 1 servers resolved and expected at least 2",
		},
		"servers_resolve_error": {
			minServers: 1,
			resolveErr: errors.New("boom"),
			errMessage: "boom",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			client := &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Status:     http.StatusText(http.StatusOK),
						Body:       io.NopCloser(strings.NewReader(locationsHTML)),
					}, nil
				}),
			}

			settings := parallelResolverSettings([]string{
				"ca1.isponeder.com", "ca2.isponeder.com", "au1.isponeder.com",
			})

			parallelResolver := common.NewMockParallelResolver(ctrl)
			if testCase.hostToIPs != nil || testCase.resolveErr != nil {
				parallelResolver.EXPECT().Resolve(ctx, settingsMatcher{expected: settings}).
					Return(testCase.hostToIPs, testCase.resolveWarnings, testCase.resolveErr)
			}

			warner := common.NewMockWarner(ctrl)
			for _, warning := range testCase.resolveWarnings {
				warner.EXPECT().Warn(warning)
			}

			updater := &Updater{
				client:           client,
				parallelResolver: parallelResolver,
				warner:           warner,
			}

			servers, err := updater.FetchServers(ctx, testCase.minServers)

			if testCase.errMessage != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, testCase.errMessage)
				if testCase.errIs != nil {
					assert.ErrorIs(t, err, testCase.errIs)
				}
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.servers, servers)
		})
	}
}

// settingsMatcher matches resolver.ParallelSettings values, ignoring the order
// of the hosts to resolve, since it comes from a map iteration.
type settingsMatcher struct {
	expected resolver.ParallelSettings
}

var _ gomock.Matcher = settingsMatcher{}

func (m settingsMatcher) Matches(x any) bool {
	settings, ok := x.(resolver.ParallelSettings)
	if !ok {
		return false
	}
	if settings.MaxFailRatio != m.expected.MaxFailRatio ||
		settings.FailEarly != m.expected.FailEarly ||
		settings.Repeat != m.expected.Repeat {
		return false
	}
	gotHosts := slices.Clone(settings.Hosts)
	wantHosts := slices.Clone(m.expected.Hosts)
	slices.Sort(gotHosts)
	slices.Sort(wantHosts)
	return slices.Equal(gotHosts, wantHosts)
}

func (m settingsMatcher) String() string {
	return fmt.Sprintf("is equal to hosts %s in any order", strings.Join(m.expected.Hosts, ", "))
}
