package api

import (
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_internetData_FetchInfo(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		ip                 netip.Addr
		token              string
		expectedURL        string
		expectedAuthHeader string
		responseStatus     int
		responseBody       string
		result             models.PublicIP
		errWrapped         error
		errMessage         string
	}{
		"own_ip_without_token": {
			expectedURL:    "https://api.internetdata.io/myip",
			responseStatus: http.StatusOK,
			responseBody: `{"ip":"146.70.116.130","hostname":"","location":{"country":"AT",` +
				`"timezone":"Europe/Vienna"},"asn":{"asn":9009,"name":"M247 Europe SRL"}}`,
			result: models.PublicIP{
				IP:           netip.MustParseAddr("146.70.116.130"),
				Country:      "Austria",
				Organization: "AS9009 M247 Europe SRL",
				Timezone:     "Europe/Vienna",
			},
		},
		"ip_with_token": {
			ip:                 netip.MustParseAddr("8.8.8.8"),
			token:              "abc",
			expectedURL:        "https://api.internetdata.io/8.8.8.8",
			expectedAuthHeader: "Bearer abc",
			responseStatus:     http.StatusOK,
			responseBody: `{"ip":"8.8.8.8","hostname":"dns.google","location":{"country":"US",` +
				`"region":"California","city":"Mountain View","postal_code":"94043","latitude":37.4,` +
				`"longitude":-122.1,"timezone":"America/Los_Angeles"},"asn":{"asn":15169,"name":"Google LLC"}}`,
			result: models.PublicIP{
				IP:           netip.MustParseAddr("8.8.8.8"),
				Region:       "California",
				Country:      "United States",
				City:         "Mountain View",
				Hostname:     "dns.google",
				Location:     "37.400000,-122.100000",
				Organization: "AS15169 Google LLC",
				PostalCode:   "94043",
				Timezone:     "America/Los_Angeles",
			},
		},
		"ip_with_free_plan_token": {
			ip:                 netip.MustParseAddr("8.8.8.8"),
			token:              "abc",
			expectedURL:        "https://api.internetdata.io/8.8.8.8",
			expectedAuthHeader: "Bearer abc",
			responseStatus:     http.StatusOK,
			responseBody: `{"ip":"8.8.8.8","hostname":"dns.google","location":{"country":"US",` +
				`"timezone":"America/Chicago"},"asn":{"asn":15169,"name":"Google LLC"}}`,
			errMessage: "no region and city for ip address 8.8.8.8: the token may not be for a paid plan",
		},
		"invalid_token": {
			token:              "abc",
			expectedURL:        "https://api.internetdata.io/myip",
			expectedAuthHeader: "Bearer abc",
			responseStatus:     http.StatusUnauthorized,
			responseBody:       `{"error":"API key is not valid"}`,
			errMessage:         "token is not valid: 401 Unauthorized",
		},
		"too_many_requests": {
			expectedURL:    "https://api.internetdata.io/myip",
			responseStatus: http.StatusTooManyRequests,
			responseBody:   `{"error":"rate limited"}`,
			errWrapped:     ErrTooManyRequests,
			errMessage: "too many requests sent for this month from https://api.internetdata.io/myip: " +
				"429 429 Too Many Requests",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{
				Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					assert.Equal(t, testCase.expectedURL, request.URL.String())
					assert.Equal(t, testCase.expectedAuthHeader, request.Header.Get("Authorization"))
					return &http.Response{
						StatusCode: testCase.responseStatus,
						Status: strconv.Itoa(testCase.responseStatus) + " " +
							http.StatusText(testCase.responseStatus),
						Body: io.NopCloser(strings.NewReader(testCase.responseBody)),
					}, nil
				}),
			}
			fetcher := newInternetData(client, testCase.token)

			result, err := fetcher.FetchInfo(t.Context(), testCase.ip)

			assert.Equal(t, testCase.result, result)
			if testCase.errMessage == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, testCase.errMessage)
			if testCase.errWrapped != nil {
				assert.ErrorIs(t, err, testCase.errWrapped)
			}
		})
	}
}

func Test_internetData_CanFetchAnyIP(t *testing.T) {
	t.Parallel()

	assert.False(t, newInternetData(nil, "").CanFetchAnyIP())
	assert.True(t, newInternetData(nil, "abc").CanFetchAnyIP())
}
