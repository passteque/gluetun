package cors

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_corsMiddleware_ServeHTTP(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		allowedOrigins  []string
		requestMethod   string
		requestHeaders  map[string]string
		statusCode      int
		responseHeaders http.Header
	}{
		"no_allowed_origin": {
			requestMethod:   http.MethodGet,
			requestHeaders:  map[string]string{"Origin": "http://dashboard.lan"},
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{},
		},
		"no_allowed_origin_preflight": {
			requestMethod: http.MethodOptions,
			requestHeaders: map[string]string{
				"Origin":                        "http://dashboard.lan",
				"Access-Control-Request-Method": "PUT",
			},
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{},
		},
		"request_without_origin": {
			allowedOrigins:  []string{"http://dashboard.lan"},
			requestMethod:   http.MethodGet,
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{"Vary": {"Origin"}},
		},
		"origin_not_allowed": {
			allowedOrigins:  []string{"http://dashboard.lan"},
			requestMethod:   http.MethodGet,
			requestHeaders:  map[string]string{"Origin": "http://dashboard.lan:3000"},
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{"Vary": {"Origin"}},
		},
		"origin_not_allowed_preflight": {
			allowedOrigins: []string{"http://dashboard.lan"},
			requestMethod:  http.MethodOptions,
			requestHeaders: map[string]string{
				"Origin":                        "https://dashboard.lan",
				"Access-Control-Request-Method": "PUT",
			},
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{"Vary": {"Origin"}},
		},
		"origin_allowed": {
			allowedOrigins: []string{"http://dashboard.lan", "https://home.lan:8443"},
			requestMethod:  http.MethodGet,
			requestHeaders: map[string]string{"Origin": "https://home.lan:8443"},
			statusCode:     http.StatusUnauthorized,
			responseHeaders: http.Header{
				"Access-Control-Allow-Origin": {"https://home.lan:8443"},
				"Vary":                        {"Origin"},
			},
		},
		"origin_allowed_preflight": {
			allowedOrigins: []string{"http://dashboard.lan"},
			requestMethod:  http.MethodOptions,
			requestHeaders: map[string]string{
				"Origin":                        "http://dashboard.lan",
				"Access-Control-Request-Method": "PUT",
			},
			statusCode: http.StatusNoContent,
			responseHeaders: http.Header{
				"Access-Control-Allow-Headers": {"Authorization, Content-Type, X-API-Key"},
				"Access-Control-Allow-Methods": {"GET, PUT"},
				"Access-Control-Allow-Origin":  {"http://dashboard.lan"},
				"Vary":                         {"Origin"},
			},
		},
		"options_without_preflight_header": {
			allowedOrigins: []string{"http://dashboard.lan"},
			requestMethod:  http.MethodOptions,
			requestHeaders: map[string]string{"Origin": "http://dashboard.lan"},
			statusCode:     http.StatusUnauthorized,
			responseHeaders: http.Header{
				"Access-Control-Allow-Origin": {"http://dashboard.lan"},
				"Vary":                        {"Origin"},
			},
		},
		"any_origin_allowed": {
			allowedOrigins:  []string{"*"},
			requestMethod:   http.MethodGet,
			requestHeaders:  map[string]string{"Origin": "http://dashboard.lan"},
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{"Access-Control-Allow-Origin": {"*"}},
		},
		"any_origin_allowed_options_without_origin": {
			allowedOrigins:  []string{"*"},
			requestMethod:   http.MethodOptions,
			requestHeaders:  map[string]string{"Access-Control-Request-Method": "GET"},
			statusCode:      http.StatusUnauthorized,
			responseHeaders: http.Header{"Access-Control-Allow-Origin": {"*"}},
		},
		"any_origin_allowed_preflight": {
			allowedOrigins: []string{"*"},
			requestMethod:  http.MethodOptions,
			requestHeaders: map[string]string{
				"Origin":                        "http://dashboard.lan",
				"Access-Control-Request-Method": "GET",
			},
			statusCode: http.StatusNoContent,
			responseHeaders: http.Header{
				"Access-Control-Allow-Headers": {"Authorization, Content-Type, X-API-Key"},
				"Access-Control-Allow-Methods": {"GET, PUT"},
				"Access-Control-Allow-Origin":  {"*"},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The child handler refuses every request, as the authentication middleware
			// does for a request without credentials.
			childHandler := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusUnauthorized)
			})
			handler := New(testCase.allowedOrigins)(childHandler)

			request := httptest.NewRequestWithContext(t.Context(), testCase.requestMethod, "/v1/vpn/status", nil)
			for key, value := range testCase.requestHeaders {
				request.Header.Set(key, value)
			}
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			assert.Equal(t, testCase.statusCode, recorder.Code)
			assert.Equal(t, testCase.responseHeaders, recorder.Header())
		})
	}
}
