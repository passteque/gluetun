package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/server/middlewares/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_newHandler(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeLogger     func(ctrl *gomock.Controller) *MockLogger
		requestMethod  string
		requestHeaders map[string]string
		statusCode     int
		allowedOrigin  string
	}{
		"cors_preflight_without_credentials": {
			makeLogger:    NewMockLogger,
			requestMethod: http.MethodOptions,
			requestHeaders: map[string]string{
				"Origin":                        "http://dashboard.lan",
				"Access-Control-Request-Method": "GET",
			},
			statusCode:    http.StatusNoContent,
			allowedOrigin: "http://dashboard.lan",
		},
		"cors_unauthorized": {
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("access to route %s unauthorized after checking for roles %s",
					"GET /v1/version", "role")
				return logger
			},
			requestMethod:  http.MethodGet,
			requestHeaders: map[string]string{"Origin": "http://dashboard.lan"},
			statusCode:     http.StatusUnauthorized,
			allowedOrigin:  "http://dashboard.lan",
		},
		"cors_authorized": {
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("access to route %s authorized for role %s",
					"GET /v1/version", "role")
				return logger
			},
			requestMethod: http.MethodGet,
			requestHeaders: map[string]string{
				"Origin":    "http://dashboard.lan",
				"X-Api-Key": "key",
			},
			statusCode:    http.StatusOK,
			allowedOrigin: "http://dashboard.lan",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			const logging = false
			corsAllowedOrigins := []string{"http://dashboard.lan"}
			authSettings := auth.Settings{Roles: []auth.Role{{
				Name: "role", Auth: auth.AuthAPIKey, APIKey: "key", Routes: []string{"GET /v1/version"},
			}}}
			const ipv6Supported = false
			handler, err := newHandler(t.Context(), testCase.makeLogger(ctrl), logging, corsAllowedOrigins,
				authSettings, models.BuildInformation{}, nil, nil, nil, nil, nil, nil, ipv6Supported)
			require.NoError(t, err)

			request := httptest.NewRequestWithContext(t.Context(), testCase.requestMethod, "/v1/version", nil)
			for key, value := range testCase.requestHeaders {
				request.Header.Set(key, value)
			}
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			assert.Equal(t, testCase.statusCode, recorder.Code)
			assert.Equal(t, testCase.allowedOrigin, recorder.Header().Get("Access-Control-Allow-Origin"))
		})
	}
}

func Test_handler_ServeHTTP(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		requestTarget  string
		expectedStatus int
		expectedBody   string
	}{
		"v0": {
			requestTarget:  "/version",
			expectedStatus: http.StatusPermanentRedirect,
			expectedBody:   "<a href=\"/v1/version\">Permanent Redirect</a>.\n\n",
		},
		"v0_with_query": {
			requestTarget:  "/version?api_key=key",
			expectedStatus: http.StatusPermanentRedirect,
			expectedBody:   "<a href=\"/v1/version\">Permanent Redirect</a>.\n\n",
		},
		"v1": {
			requestTarget:  "/v1/version",
			expectedStatus: http.StatusOK,
			expectedBody:   "{\"version\":\"v1.2.3\",\"commit\":\"\",\"created\":\"\"}\n",
		},
		"v1_with_trailing_slash": {
			requestTarget:  "/v1/version/",
			expectedStatus: http.StatusOK,
			expectedBody:   "{\"version\":\"v1.2.3\",\"commit\":\"\",\"created\":\"\"}\n",
		},
		"v1_with_query": {
			requestTarget:  "/v1/version?api_key=key",
			expectedStatus: http.StatusOK,
			expectedBody:   "{\"version\":\"v1.2.3\",\"commit\":\"\",\"created\":\"\"}\n",
		},
		"v1_unknown_route_with_query": {
			requestTarget:  "/v1/unknown?api_key=key",
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "GET /unknown not found\n",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			httpHandler := &handler{
				v0: &handlerV0{},
				v1: &handlerV1{buildInfo: models.BuildInformation{Version: "v1.2.3"}},
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testCase.requestTarget, nil)
			recorder := httptest.NewRecorder()

			httpHandler.ServeHTTP(recorder, request)

			assert.Equal(t, testCase.expectedStatus, recorder.Code)
			assert.Equal(t, testCase.expectedBody, recorder.Body.String())
		})
	}
}
