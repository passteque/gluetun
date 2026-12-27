package log

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_logMiddleware_ServeHTTP(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		enabled       bool
		makeLogger    func(ctrl *gomock.Controller) *MockLogger
		requestTarget string
	}{
		"disabled": {
			makeLogger: func(_ *gomock.Controller) *MockLogger {
				return nil
			},
			requestTarget: "/v1/version",
		},
		"enabled": {
			enabled: true,
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("418 GET /v1/version wrote 4B to 192.0.2.1:1234 in 1s")
				return logger
			},
			requestTarget: "/v1/version",
		},
		"query_not_logged": {
			enabled: true,
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("418 GET /v1/version wrote 4B to 192.0.2.1:1234 in 1s")
				return logger
			},
			requestTarget: "/v1/version?api_key=key",
		},
		"path_logged_escaped": {
			enabled: true,
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("418 GET /v1/a%0Ab wrote 4B to 192.0.2.1:1234 in 1s")
				return logger
			},
			requestTarget: "/v1/a%0Ab",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			now := time.Unix(0, 0)
			timeNow := func() time.Time {
				now = now.Add(time.Second)
				return now
			}
			middleware := &logMiddleware{
				childHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusTeapot)
					_, err := w.Write([]byte("body"))
					assert.NoError(t, err)
				}),
				logger:  testCase.makeLogger(ctrl),
				timeNow: timeNow,
				enabled: testCase.enabled,
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testCase.requestTarget, nil)
			recorder := httptest.NewRecorder()

			middleware.ServeHTTP(recorder, request)

			assert.Equal(t, http.StatusTeapot, recorder.Code)
			assert.Equal(t, "body", recorder.Body.String())
		})
	}
}
