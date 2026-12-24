package updater

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(r *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func Test_Updater_FetchServers(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		responseBody string
		servers      []models.Server
	}{
		"success": {
			responseBody: `{"servers": [
				{"country": "Serbia", "city": "Belgrade", "hostname": "beg-001.vpn.privado.io", "ip": "1.2.3.4"},
				{"country": "Albania", "city": "Tirana", "hostname": "tia-005.vpn.privado.io", "ip": "5.6.7.8"}
			]}`,
			servers: []models.Server{
				{
					VPN:      vpn.OpenVPN,
					Country:  "Albania",
					City:     "Tirana",
					Hostname: "tia-005.vpn.privado.io",
					TCP:      true,
					UDP:      true,
					IPs:      []netip.Addr{netip.AddrFrom4([4]byte{5, 6, 7, 8})},
				},
				{
					VPN:      vpn.OpenVPN,
					Country:  "Serbia",
					City:     "Belgrade",
					Hostname: "beg-001.vpn.privado.io",
					TCP:      true,
					UDP:      true,
					IPs:      []netip.Addr{netip.AddrFrom4([4]byte{1, 2, 3, 4})},
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(testCase.responseBody)),
					}, nil
				}),
			}
			updater := New(client, nil)

			servers, err := updater.FetchServers(t.Context(), len(testCase.servers))

			require.NoError(t, err)
			assert.Equal(t, testCase.servers, servers)
		})
	}
}
