package privateinternetaccess

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// newFakeHTTPClient returns a http client answering every request with the
// given status code and body, or with the transport error.
func newFakeHTTPClient(statusCode int, body string, errTransport error) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if errTransport != nil {
			return nil, errTransport
		}
		return &http.Response{
			StatusCode: statusCode,
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}
}

type testContextKey struct{}

const testContextValue = "test context value"

// newAPIContextMatcher matches the context given to the restricted net client,
// which is derived from the caller one with the api request timeout added.
func newAPIContextMatcher() gomock.Matcher {
	return gomock.Cond(func(apiContext context.Context) bool {
		if apiContext.Value(testContextKey{}) != testContextValue {
			return false
		}
		_, hasTimeout := apiContext.Deadline()
		return hasTimeout && apiContext.Err() == nil
	})
}

func Test_selectPort(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		groups             []apiPortGroup
		preferredPort      uint16
		expectedPort       uint16
		expectedErrMessage string
	}{
		"preferred_port_served": {
			groups:        []apiPortGroup{{Name: "openvpn_tcp", Ports: []uint16{80, 443, 8443}}},
			preferredPort: 8443,
			expectedPort:  8443,
		},
		"preferred_port_retired": {
			groups:        []apiPortGroup{{Name: "openvpn_tcp", Ports: []uint16{80, 443, 853}}},
			preferredPort: 8443,
			expectedPort:  853,
		},
		"several_groups": {
			groups: []apiPortGroup{
				{Name: "legacy", Ports: []uint16{53, 123}},
				{Name: "current", Ports: []uint16{853, 8080}},
			},
			preferredPort: 1198,
			expectedPort:  8080,
		},
		"no_group": {
			preferredPort:      8443,
			expectedErrMessage: "no port found in api port groups",
		},
		"only_empty_groups": {
			groups:             []apiPortGroup{{Name: "openvpn_tcp"}},
			preferredPort:      8443,
			expectedErrMessage: "no port found in api port groups",
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			port, err := selectPort(testCase.groups, testCase.preferredPort)

			if testCase.expectedErrMessage != "" {
				assert.ErrorContains(t, err, testCase.expectedErrMessage)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, testCase.expectedPort, port)
		})
	}
}

func Test_Provider_apiConnectionDefaults(t *testing.T) {
	t.Parallel()

	const groupsBothServed = `{"groups":{"ovpnudp":[{"name":"openvpn_udp","ports":[8080,853,123,53]}],` +
		`"ovpntcp":[{"name":"openvpn_tcp","ports":[80,443,853,8443]}]}}`

	preferred := utils.NewConnectionDefaults(8443, 8080, wireguardRegistrationPort)

	testCases := map[string]struct {
		statusCode         int
		body               string
		errRouteOpen       error
		errTransport       error
		errCleanup         error
		expectedDefaults   utils.ConnectionDefaults
		expectedErrMessage string
		expectedWarning    string
	}{
		"builtin_ports_served": {
			statusCode:       http.StatusOK,
			body:             groupsBothServed + "\n-----BEGIN PUBLIC KEY-----\nsignature\n",
			expectedDefaults: utils.NewConnectionDefaults(8443, 8080, wireguardRegistrationPort),
		},
		"builtin_ports_retired": {
			statusCode: http.StatusOK,
			body: `{"groups":{"ovpnudp":[{"name":"openvpn_udp","ports":[853,123,53]}],` +
				`"ovpntcp":[{"name":"openvpn_tcp","ports":[80,443]}]}}`,
			expectedDefaults: utils.NewConnectionDefaults(443, 853, wireguardRegistrationPort),
		},
		"error_status_code": {
			statusCode:         http.StatusForbidden,
			expectedErrMessage: "unexpected HTTP status code 403",
		},
		"malformed_body": {
			statusCode:         http.StatusOK,
			body:               "not json",
			expectedErrMessage: "decoding api response body: invalid character 'o' in literal null",
		},
		"no_udp_port": {
			statusCode: http.StatusOK,
			body: `{"groups":{"ovpnudp":[{"name":"openvpn_udp","ports":[]}],` +
				`"ovpntcp":[{"name":"openvpn_tcp","ports":[80]}]}}`,
			expectedErrMessage: "selecting default udp port from api: " +
				"no port found in api port groups",
		},
		"route_open_error": {
			errRouteOpen:       errors.New("some route open error"),
			expectedErrMessage: "opening route to api host: some route open error",
		},
		"transport_error": {
			statusCode:   http.StatusOK,
			errTransport: errors.New("some transport error"),
			// The http client wraps the transport error into an url.Error.
			expectedErrMessage: `Get "https://serverlist.piaservers.net/vpninfo/servers/v7": ` +
				"some transport error",
		},
		"cleanup_error": {
			statusCode:       http.StatusOK,
			body:             groupsBothServed,
			errCleanup:       errors.New("some cleanup error"),
			expectedDefaults: utils.NewConnectionDefaults(8443, 8080, wireguardRegistrationPort),
			expectedWarning:  "failed to clean up restricted https connection: some cleanup error",
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			// No Warn call is expected unless the test case defines one.
			warner := common.NewMockWarner(ctrl)
			if testCase.expectedWarning != "" {
				warner.EXPECT().Warn(testCase.expectedWarning)
			}
			restrictedNetClient := NewMockRestrictedNetClient(ctrl)
			if testCase.errRouteOpen != nil {
				restrictedNetClient.EXPECT().
					OpenHTTPSByHostname(newAPIContextMatcher(), apiHostname).
					Return(nil, nil, testCase.errRouteOpen)
			} else {
				restrictedNetClient.EXPECT().
					OpenHTTPSByHostname(newAPIContextMatcher(), apiHostname).
					Return(newFakeHTTPClient(testCase.statusCode, testCase.body, testCase.errTransport),
						func() error { return testCase.errCleanup }, nil)
			}

			provider := &Provider{
				restrictedNetClient: restrictedNetClient,
				timeNow:             time.Now,
				warner:              warner,
			}

			callerContext := context.WithValue(t.Context(), testContextKey{}, testContextValue)
			defaults, err := provider.apiConnectionDefaults(callerContext, preferred)

			if testCase.expectedErrMessage != "" {
				assert.ErrorContains(t, err, testCase.expectedErrMessage)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, testCase.expectedDefaults, defaults)
		})
	}
}

func Test_Provider_getConnectionDefaults(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		allowAPIWithoutVPN bool
		apiFails           bool
		calls              int
		advance            time.Duration
		apiCalls           int
		expectedDefaults   utils.ConnectionDefaults
		expectedWarning    string
	}{
		"api_not_allowed": {
			allowAPIWithoutVPN: false,
			calls:              2,
			apiCalls:           0,
			expectedDefaults:   utils.NewConnectionDefaults(8443, 8080, wireguardRegistrationPort),
		},
		"api_allowed": {
			allowAPIWithoutVPN: true,
			calls:              1,
			apiCalls:           1,
			expectedDefaults:   utils.NewConnectionDefaults(8443, 853, wireguardRegistrationPort),
		},
		"api_allowed_and_cached": {
			allowAPIWithoutVPN: true,
			calls:              2,
			advance:            time.Hour,
			apiCalls:           1,
			expectedDefaults:   utils.NewConnectionDefaults(8443, 853, wireguardRegistrationPort),
		},
		"api_allowed_and_cache_expired": {
			allowAPIWithoutVPN: true,
			calls:              2,
			advance:            apiDefaultsTTL + time.Nanosecond,
			apiCalls:           2,
			expectedDefaults:   utils.NewConnectionDefaults(8443, 853, wireguardRegistrationPort),
		},
		"api_allowed_and_failing": {
			allowAPIWithoutVPN: true,
			apiFails:           true,
			calls:              1,
			apiCalls:           1,
			expectedDefaults:   utils.NewConnectionDefaults(8443, 8080, wireguardRegistrationPort),
			expectedWarning: "getting default ports from the private internet access api: " +
				`Get "https://serverlist.piaservers.net/vpninfo/servers/v7": ` +
				"some transport error, falling back on the built-in ports (tcp 8443 udp 8080)",
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			// No Warn call is expected unless the test case defines one.
			warner := common.NewMockWarner(ctrl)
			if testCase.expectedWarning != "" {
				warner.EXPECT().Warn(testCase.expectedWarning)
			}

			// The restricted net client is not used when the api is not allowed.
			var restrictedNetClient RestrictedNetClient
			if testCase.apiCalls > 0 {
				// The built-in tcp port is served by the fake api, the built-in
				// udp one having been retired in its favor.
				const body = `{"groups":{"ovpnudp":[{"name":"openvpn_udp","ports":[853,123,53]}],` +
					`"ovpntcp":[{"name":"openvpn_tcp","ports":[80,443,853,8443]}]}}`
				var errTransport error
				if testCase.apiFails {
					errTransport = errors.New("some transport error")
				}
				httpClient := newFakeHTTPClient(http.StatusOK, body, errTransport)
				mockRestrictedNetClient := NewMockRestrictedNetClient(ctrl)
				mockRestrictedNetClient.EXPECT().
					OpenHTTPSByHostname(newAPIContextMatcher(), apiHostname).
					Times(testCase.apiCalls).
					Return(httpClient, func() error { return nil }, nil)
				restrictedNetClient = mockRestrictedNetClient
			}

			now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			provider := &Provider{
				timeNow:             func() time.Time { return now },
				warner:              warner,
				restrictedNetClient: restrictedNetClient,
				allowAPIWithoutVPN:  testCase.allowAPIWithoutVPN,
			}

			callerContext := context.WithValue(t.Context(), testContextKey{}, testContextValue)
			var defaults utils.ConnectionDefaults
			for i := range testCase.calls {
				if i > 0 {
					now = now.Add(testCase.advance)
				}
				defaults = provider.getConnectionDefaults(callerContext)
			}

			assert.Equal(t, testCase.expectedDefaults, defaults)
		})
	}
}
