package privateinternetaccess

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/qdm12/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_unpackPayload(t *testing.T) {
	t.Parallel()

	const exampleToken = "token"
	const examplePort = 2000
	exampleExpiration := time.Unix(1000, 0).UTC()

	testCases := map[string]struct {
		payload    string
		port       uint16
		token      string
		expiration time.Time
		err        error
	}{
		"valid payload": {
			payload:    makePIAPayload(t, exampleToken, examplePort, exampleExpiration),
			port:       examplePort,
			token:      exampleToken,
			expiration: exampleExpiration,
			err:        nil,
		},
		"invalid base64 payload": {
			payload: "invalid",
			err:     errors.New("illegal base64 data at input byte 4: for payload: invalid"),
		},
		"invalid json payload": {
			payload: base64.StdEncoding.EncodeToString([]byte{1}),
			err:     errors.New("invalid character '\\x01' looking for beginning of value: for data: \x01"),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			port, token, expiration, err := unpackPayload(testCase.payload)

			if testCase.err != nil {
				require.Error(t, err)
				assert.Equal(t, testCase.err.Error(), err.Error())
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, testCase.port, port)
			assert.Equal(t, testCase.token, token)
			assert.Equal(t, testCase.expiration, expiration)
		})
	}
}

func makePIAPayload(t *testing.T, token string, port uint16, expiration time.Time) (payload string) {
	t.Helper()

	data := piaPayload{
		Token:      token,
		Port:       port,
		Expiration: expiration,
	}

	b, err := json.Marshal(data)
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(b)
}

func mustEncodeBase64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func Test_packPayload(t *testing.T) {
	t.Parallel()

	legacyExpiration, err := time.Parse(time.RFC3339Nano, "2027-02-10T08:13:33.63493373Z")
	require.NoError(t, err)

	testCases := map[string]struct {
		port            uint16
		token           string
		expiration      time.Time
		expectedPayload string
	}{
		"keeps_trailing_zero_nanoseconds": {
			port:       2000,
			token:      "token",
			expiration: time.Date(2027, 2, 10, 8, 13, 33, 634933730, time.UTC),
			expectedPayload: mustEncodeBase64(
				`{"token":"token","port":2000,"expires_at":"2027-02-10T08:13:33.634933730Z"}`),
		},
		"pads_whole_second": {
			port:       2000,
			token:      "token",
			expiration: time.Date(2027, 2, 10, 8, 13, 33, 0, time.UTC),
			expectedPayload: mustEncodeBase64(
				`{"token":"token","port":2000,"expires_at":"2027-02-10T08:13:33.000000000Z"}`),
		},
		"pads_legacy_saved_expiration": {
			port:       2000,
			token:      "token",
			expiration: legacyExpiration,
			expectedPayload: mustEncodeBase64(
				`{"token":"token","port":2000,"expires_at":"2027-02-10T08:13:33.634933730Z"}`),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			payload, err := packPayload(testCase.port, testCase.token, testCase.expiration)
			require.NoError(t, err)

			assert.Equal(t, testCase.expectedPayload, payload)
		})
	}
}

func Test_replaceInString(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		s             string
		substitutions map[string]string
		result        string
	}{
		"empty": {},
		"multiple replacements": {
			s: "https://test.com/username/password/",
			substitutions: map[string]string{
				"username": "xxx",
				"password": "yyy",
			},
			result: "https://test.com/xxx/yyy/",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := replaceInString(testCase.s, testCase.substitutions)
			assert.Equal(t, testCase.result, result)
		})
	}
}

func Test_bindPort(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		statusCode      int
		responseBody    string
		expectedErr     error
		expectedErrPart string
	}{
		"success": {
			statusCode:   http.StatusOK,
			responseBody: `{"status":"OK","message":"port scheduled for add"}`,
		},
		"busy_port_lowercase_message": {
			statusCode:      http.StatusConflict,
			responseBody:    `{"status":"","message":"port 1234 is busy. Please use another server"}`,
			expectedErr:     errPortBusy,
			expectedErrPart: "port is busy: 1234 - Please use another server",
		},
		"busy_port_capitalized_message": {
			statusCode:      http.StatusConflict,
			responseBody:    `{"status":"","message":"Port 1234 is busy. Please use another server"}`,
			expectedErr:     errPortBusy,
			expectedErrPart: "port is busy: 1234 - Please use another server",
		},
		"conflict_with_unexpected_message": {
			statusCode:      http.StatusConflict,
			responseBody:    `{"status":"","message":"something else"}`,
			expectedErrPart: `port is busy response received with unexpected message "something else"`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{
				Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					assert.Equal(t, "10.0.0.1:19999", request.URL.Host)
					assert.Equal(t, "/bindPort", request.URL.Path)
					return &http.Response{
						StatusCode: testCase.statusCode,
						Body:       io.NopCloser(strings.NewReader(testCase.responseBody)),
					}, nil
				}),
			}
			data := piaPortForwardData{
				Port:       1234,
				Token:      "token",
				Signature:  "signature",
				Expiration: time.Unix(0, 0).UTC(),
			}

			err := bindPort(t.Context(), client, netip.AddrFrom4([4]byte{10, 0, 0, 1}), data)

			if testCase.expectedErrPart == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, testCase.expectedErrPart)
			if testCase.expectedErr != nil {
				assert.ErrorIs(t, err, testCase.expectedErr)
			}
		})
	}
}

func Test_bindWithRefresh(t *testing.T) {
	t.Parallel()

	errBadSignature := &statusError{
		url:    "https://www.privateinternetaccess.com/gateway/v2/portforward/bindport",
		code:   http.StatusUnauthorized,
		status: "401 Unauthorized",
		body:   `status "ERROR" and message "bad signature"`,
	}
	errService := &statusError{
		url:    errBadSignature.url,
		code:   http.StatusServiceUnavailable,
		status: "503 Service Unavailable",
		body:   `status "ERROR" and message "service unavailable"`,
	}
	errTimeout := errors.New("context deadline exceeded")

	tests := map[string]struct {
		bindErrs        []error
		refreshErr      error
		cancelAfterBind int
		expectedBinds   int
		expectedRefresh int
		expectedErr     error
		expectedErrPart string
	}{
		"success_on_first_bind": {
			expectedBinds:   1,
			expectedRefresh: 0,
		},
		"busy_port_then_success": {
			bindErrs:        []error{errPortBusy},
			expectedBinds:   2,
			expectedRefresh: 1,
		},
		"rejected_signature_recovers_within_the_limit": {
			bindErrs:        []error{errBadSignature, errBadSignature},
			expectedBinds:   3,
			expectedRefresh: 2,
		},
		"gives_up_after_3_consecutive_rejections": {
			bindErrs:        []error{errBadSignature, errBadSignature, errBadSignature},
			expectedBinds:   3,
			expectedRefresh: 2,
			expectedErrPart: "binding port: HTTP status code not OK",
		},
		"timeout_is_returned_for_service_retry": {
			bindErrs:        []error{errTimeout},
			expectedBinds:   1,
			expectedRefresh: 0,
			expectedErrPart: "binding port: context deadline exceeded",
		},
		"server_5xx_is_returned_for_service_retry": {
			bindErrs:        []error{errService},
			expectedBinds:   1,
			expectedRefresh: 0,
			expectedErrPart: "binding port: HTTP status code not OK",
		},
		"busy_port_failures_do_not_count_toward_the_limit": {
			bindErrs:        []error{errBadSignature, errPortBusy, errBadSignature, errPortBusy, errBadSignature},
			expectedBinds:   5,
			expectedRefresh: 4,
			expectedErrPart: "binding port: HTTP status code not OK",
		},
		"refresh_error_is_returned": {
			bindErrs:        []error{errBadSignature},
			refreshErr:      errors.New("token rejected"),
			expectedBinds:   1,
			expectedRefresh: 1,
			expectedErrPart: "refreshing port forward data: token rejected",
		},
		"ctx_canceled_waits_no_longer": {
			bindErrs:        []error{errPortBusy, errPortBusy},
			cancelAfterBind: 2,
			expectedBinds:   2,
			expectedRefresh: 2,
			expectedErr:     context.Canceled,
		},
	}

	for name, testCase := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			var binds, refreshes int
			bind := func() error {
				binds++
				if testCase.cancelAfterBind != 0 && binds == testCase.cancelAfterBind {
					cancel()
				}
				if testCase.cancelAfterBind != 0 && binds > testCase.cancelAfterBind {
					t.Error("bind called after the context was canceled")
				}
				if binds <= len(testCase.bindErrs) {
					return testCase.bindErrs[binds-1]
				}
				return nil
			}
			refresh := func() error {
				refreshes++
				return testCase.refreshErr
			}

			logger := log.New(log.SetLevel(log.LevelError))

			err := bindWithRefresh(ctx, logger, bind, refresh)

			assert.Equal(t, testCase.expectedBinds, binds)
			assert.Equal(t, testCase.expectedRefresh, refreshes)
			if testCase.expectedErr != nil {
				assert.ErrorIs(t, err, testCase.expectedErr)
			}
			switch {
			case testCase.expectedErrPart != "":
				assert.ErrorContains(t, err, testCase.expectedErrPart)
			case testCase.expectedErr == nil:
				assert.NoError(t, err)
			}
		})
	}
}

type roundTripFunc func(request *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
