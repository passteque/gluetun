package httpproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
)

func Test_handler_isAuthorized(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		username           string
		password           string
		proxyAuthorization string
		makeLogger         func(ctrl *gomock.Controller) *MockLogger
		authorized         bool
		statusCode         int
		proxyAuthenticate  string
	}{
		"no_username_set": {
			authorized: true,
			statusCode: http.StatusOK,
		},
		"no_header": {
			username:          "user",
			password:          "password",
			statusCode:        http.StatusProxyAuthRequired,
			proxyAuthenticate: `Basic realm="Access to Gluetun over HTTP"`,
		},
		"not_base64": {
			username:           "user",
			password:           "password",
			proxyAuthorization: "Basic user:password",
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("Cannot decode Proxy-Authorization header value from " +
					"192.0.2.1:1234: illegal base64 data at input byte 4")
				return logger
			},
			statusCode:        http.StatusProxyAuthRequired,
			proxyAuthenticate: `Basic realm="Access to Gluetun over HTTP"`,
		},
		"no_colon": {
			username:           "user",
			password:           "password",
			proxyAuthorization: "Basic dXNlcg==", // user
			statusCode:         http.StatusBadRequest,
		},
		"matching_credentials": {
			username:           "user",
			password:           "password",
			proxyAuthorization: "Basic dXNlcjpwYXNzd29yZA==", // user:password
			authorized:         true,
			statusCode:         http.StatusOK,
		},
		"matching_password_with_colons": {
			username:           "user",
			password:           "pass:word:",
			proxyAuthorization: "Basic dXNlcjpwYXNzOndvcmQ6", // user:pass:word:
			authorized:         true,
			statusCode:         http.StatusOK,
		},
		"mismatching_password_with_colon": {
			username:           "user",
			password:           "pass",
			proxyAuthorization: "Basic dXNlcjpwYXNzOndvcmQ=", // user:pass:word
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info(`Username ("user") or password ("pass:word") mismatch from 192.0.2.1:1234`)
				logger.EXPECT().Debug(`username provided "user" and password provided "pass:word"`)
				return logger
			},
			statusCode:        http.StatusProxyAuthRequired,
			proxyAuthenticate: `Basic realm="Access to Gluetun over HTTP"`,
		},
		"mismatching_username_with_matching_password": {
			username:           "user",
			password:           "pass:word",
			proxyAuthorization: "Basic dXNyZTpwYXNzOndvcmQ=", // usre:pass:word
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info(`Username ("usre") or password ("pass:word") mismatch from 192.0.2.1:1234`)
				logger.EXPECT().Debug(`username provided "usre" and password provided "pass:word"`)
				return logger
			},
			statusCode:        http.StatusProxyAuthRequired,
			proxyAuthenticate: `Basic realm="Access to Gluetun over HTTP"`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			var logger *MockLogger
			if testCase.makeLogger != nil {
				logger = testCase.makeLogger(ctrl)
			}
			proxyHandler := &handler{
				logger:   logger,
				username: testCase.username,
				password: testCase.password,
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/", nil)
			if testCase.proxyAuthorization != "" {
				request.Header.Set("Proxy-Authorization", testCase.proxyAuthorization)
			}
			responseWriter := httptest.NewRecorder()

			authorized := proxyHandler.isAuthorized(responseWriter, request)

			assert.Equal(t, testCase.authorized, authorized)
			assert.Equal(t, testCase.statusCode, responseWriter.Code)
			assert.Equal(t, testCase.proxyAuthenticate, responseWriter.Header().Get("Proxy-Authenticate"))
		})
	}
}
