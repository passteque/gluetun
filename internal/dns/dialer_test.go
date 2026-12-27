package dns

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/qdm12/dns/v2/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_renewableDialer_renew(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		reusableConns  bool
		newDialerErr   error
		errMessage     string
		connSettingErr error
	}{
		"dialer_creation_error": {
			reusableConns: true,
			newDialerErr:  errors.New("test error"),
			errMessage:    "test error",
		},
		"reusable_connection_closed": {
			reusableConns:  true,
			connSettingErr: io.ErrClosedPipe,
		},
		"single_use_connection_left_open": {},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			conn, remoteConn := net.Pipe()
			t.Cleanup(func() {
				_ = conn.Close()
				_ = remoteConn.Close()
			})

			oldDialer := NewMockDialer(ctrl)
			gomock.InOrder(
				oldDialer.EXPECT().Dial(t.Context(), "tcp", "address").Return(conn, nil),
				oldDialer.EXPECT().ReusableConnsSupported().Return(testCase.reusableConns),
			)
			newDialer := NewMockDialer(ctrl)
			dialers := []server.Dialer{oldDialer, newDialer}
			dialer, err := newRenewableDialer(func() (server.Dialer, error) {
				next := dialers[0]
				dialers = dialers[1:]
				if next == newDialer && testCase.newDialerErr != nil {
					return nil, testCase.newDialerErr
				}
				return next, nil
			})
			require.NoError(t, err)
			_, err = dialer.Dial(t.Context(), "tcp", "address")
			require.NoError(t, err)

			err = dialer.renew()

			expectedDialer := newDialer
			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
				expectedDialer = oldDialer
			}
			assert.Same(t, expectedDialer, dialer.current)
			err = conn.SetDeadline(time.Time{})
			assert.ErrorIs(t, err, testCase.connSettingErr)
		})
	}
}
