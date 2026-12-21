package icmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func Test_wrapConnErr(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		err            error
		makeCtx        func() (ctx context.Context, cancel context.CancelFunc)
		expErrIs       error
		expErrContains string
	}{
		"sendto_refused_by_the_kernel": {
			err: &net.OpError{
				Op: "sendto", Net: "ip4:icmp",
				Err: os.NewSyscallError("sendto", syscall.EPERM),
			},
			makeCtx: func() (ctx context.Context, cancel context.CancelFunc) {
				return t.Context(), func() {}
			},
			expErrIs:       ErrSendNotPermitted,
			expErrContains: "sending not permitted",
		},
		"sendto_refused_without_a_syscall_wrap": {
			err: fmt.Errorf("sendto ip4:icmp 1.1.1.1: %w", syscall.EPERM),
			makeCtx: func() (ctx context.Context, cancel context.CancelFunc) {
				return t.Context(), func() {}
			},
			expErrIs:       ErrSendNotPermitted,
			expErrContains: "sending not permitted",
		},
		"sendto_refusal_wins_over_the_expired_ping_context": {
			err: &net.OpError{
				Op: "sendto", Net: "ip6:ipv6-icmp",
				Err: os.NewSyscallError("sendto", syscall.EPERM),
			},
			makeCtx: func() (ctx context.Context, cancel context.CancelFunc) {
				return context.WithTimeout(t.Context(), -time.Second)
			},
			expErrIs:       ErrSendNotPermitted,
			expErrContains: "sending not permitted",
		},
		"read_on_expired_ping_context": {
			err: fmt.Errorf("read ip4:icmp %s: %w", net.ErrClosed, net.ErrClosed),
			makeCtx: func() (ctx context.Context, cancel context.CancelFunc) {
				return context.WithTimeout(t.Context(), -time.Second)
			},
			expErrIs:       errTimeout,
			expErrContains: "operation timed out: after 1s",
		},
		"read_on_canceled_context": {
			err: net.ErrClosed,
			makeCtx: func() (ctx context.Context, cancel context.CancelFunc) {
				ctx, cancel = context.WithCancel(t.Context())
				cancel()
				return ctx, cancel
			},
			expErrIs:       context.Canceled,
			expErrContains: "context canceled",
		},
		"unrelated_error_is_kept": {
			err: errors.New("read ip4:icmp: connection reset by peer"),
			makeCtx: func() (ctx context.Context, cancel context.CancelFunc) {
				return t.Context(), func() {}
			},
			expErrContains: "read ip4:icmp: connection reset by peer",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := testCase.makeCtx()
			t.Cleanup(cancel)
			const pingTimeout = time.Second // for error wrapping only
			err := wrapConnErr(testCase.err, ctx, pingTimeout)

			if testCase.expErrContains == "" {
				assert.NoError(t, err)
				return
			} else if testCase.expErrIs != nil {
				assert.ErrorIs(t, err, testCase.expErrIs)
				assert.ErrorContains(t, err, testCase.expErrContains)
			}
		})
	}
}
