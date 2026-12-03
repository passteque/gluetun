package privateinternetaccess

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

func Test_bindWithRefresh(t *testing.T) {
	t.Parallel()

	errBadSignature := errors.New("HTTP status code not OK: 401 Unauthorized: bad signature")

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
			expectedErrPart: "binding port: HTTP status code not OK: 401 Unauthorized: bad signature",
		},
		"busy_port_failures_do_not_count_toward_the_limit": {
			bindErrs:        []error{errBadSignature, errPortBusy, errBadSignature, errPortBusy, errBadSignature},
			expectedBinds:   5,
			expectedRefresh: 4,
			expectedErrPart: "binding port: HTTP status code not OK: 401",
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
			defer cancel()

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
