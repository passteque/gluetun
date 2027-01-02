package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_basicAuthMethod_isAuthorized(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		username        string
		password        string
		requestUsername string
		requestPassword string
		sendBasicAuth   bool
		authorized      bool
		wantHeaders     http.Header
	}{
		"missing_header": {
			username: "admin",
			password: "secret",
			wantHeaders: http.Header{
				"Www-Authenticate": {`Basic realm="restricted", charset="UTF-8"`},
			},
		},
		"matching_credentials": {
			username:        "admin",
			password:        "secret",
			requestUsername: "admin",
			requestPassword: "secret",
			sendBasicAuth:   true,
			authorized:      true,
			wantHeaders:     http.Header{},
		},
		"wrong_password": {
			username:        "admin",
			password:        "secret",
			requestUsername: "admin",
			requestPassword: "wrong",
			sendBasicAuth:   true,
			wantHeaders:     http.Header{},
		},
		"shifted_boundary_split": {
			username:        "admin",
			password:        "secret",
			requestUsername: "adm",
			requestPassword: "insecret",
			sendBasicAuth:   true,
			wantHeaders:     http.Header{},
		},
		"empty_username_concatenated_password": {
			username:        "admin",
			password:        "secret",
			requestPassword: "adminsecret",
			sendBasicAuth:   true,
			wantHeaders:     http.Header{},
		},
		"concatenated_username_empty_password": {
			username:        "admin",
			password:        "secret",
			requestUsername: "adminsecret",
			sendBasicAuth:   true,
			wantHeaders:     http.Header{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			method := newBasicAuthMethod(testCase.username, testCase.password)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/", nil)
			if testCase.sendBasicAuth {
				request.SetBasicAuth(testCase.requestUsername, testCase.requestPassword)
			}
			headers := make(http.Header)

			authorized := method.isAuthorized(headers, request)

			assert.Equal(t, testCase.authorized, authorized)
			assert.Equal(t, testCase.wantHeaders, headers)
		})
	}
}

func Test_basicAuthMethod_equal(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		method *basicAuthMethod
		other  authorizationChecker
		equal  bool
	}{
		"same_credentials": {
			method: newBasicAuthMethod("admin", "secret"),
			other:  newBasicAuthMethod("admin", "secret"),
			equal:  true,
		},
		"shifted_boundary_credentials": {
			method: newBasicAuthMethod("admin", "secret"),
			other:  newBasicAuthMethod("adm", "insecret"),
		},
		"different_method_type": {
			method: newBasicAuthMethod("admin", "secret"),
			other:  newNoneMethod(),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			equal := testCase.method.equal(testCase.other)

			assert.Equal(t, testCase.equal, equal)
		})
	}
}
