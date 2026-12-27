package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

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
