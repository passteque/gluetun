package healthcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/healthcheck/icmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Checker_fullcheck(t *testing.T) {
	t.Parallel()

	t.Run("canceled real dialer", func(t *testing.T) {
		t.Parallel()

		dialer := &net.Dialer{}
		addresses := []string{"badaddress:9876", "cloudflare.com:443", "google.com:443"}

		checker := &Checker{
			dialer:       dialer,
			tlsDialAddrs: addresses,
		}

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		err := checker.fullPeriodicCheck(canceledCtx)

		require.Error(t, err)
		assert.EqualError(t, err, "TCP+TLS dial: context canceled")
	})

	t.Run("dial localhost:0", func(t *testing.T) {
		t.Parallel()

		const timeout = 100 * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		listenConfig := &net.ListenConfig{}
		listener, err := listenConfig.Listen(ctx, "tcp4", "localhost:0")
		require.NoError(t, err)
		t.Cleanup(func() {
			err = listener.Close()
			assert.NoError(t, err)
		})

		listeningAddress := listener.Addr()

		dialer := &net.Dialer{}
		checker := &Checker{
			dialer:       dialer,
			tlsDialAddrs: []string{listeningAddress.String()},
		}

		err = checker.fullPeriodicCheck(ctx)

		assert.NoError(t, err)
	})
}

func Test_makeAddressToDial(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		address       string
		addressToDial string
		err           error
	}{
		"host without port": {
			address:       "test.com",
			addressToDial: "test.com:443",
		},
		"host with port": {
			address:       "test.com:80",
			addressToDial: "test.com:80",
		},
		"bad address": {
			address: "test.com::",
			err:     fmt.Errorf("splitting host and port from address: address test.com::: too many colons in address"), //nolint:lll
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			addressToDial, err := makeAddressToDial(testCase.address)

			assert.Equal(t, testCase.addressToDial, addressToDial)
			if testCase.err != nil {
				assert.EqualError(t, err, testCase.err.Error())
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

type testContextKey struct{}

const testContextValue = "small check context"

// conditionMatcher is a gomock.Matcher backed by a function, defined because
// the github.com/golang/mock library used by this branch does not provide
// gomock.Cond.
type conditionMatcher struct {
	description string
	matchFunc   func(argument any) bool
}

func (m conditionMatcher) Matches(x any) bool {
	return m.matchFunc(x)
}

func (m conditionMatcher) String() string {
	return m.description
}

// newCheckContextMatcher matches the context of a single try of a periodic
// check, which the [Checker] derives from the caller one with a timeout added.
func newCheckContextMatcher() conditionMatcher {
	return conditionMatcher{
		description: "matches a check context derived from the caller one with a timeout",
		matchFunc: func(argument any) bool {
			checkContext, ok := argument.(context.Context)
			if !ok {
				return false
			}
			if checkContext.Value(testContextKey{}) != testContextValue {
				return false
			}
			_, hasTimeout := checkContext.Deadline()
			return hasTimeout && checkContext.Err() == nil
		},
	}
}

// newErrorMessageMatcher matches an error with the same message as the wanted
// one. The [Checker] logs the error a check returned, and a test case cannot
// share the error instance between the scripted check result and the expected
// logged message.
func newErrorMessageMatcher(wanted error) conditionMatcher {
	return conditionMatcher{
		description: "matches an error with message " + wanted.Error(),
		matchFunc: func(argument any) bool {
			err, ok := argument.(error)
			return ok && err.Error() == wanted.Error()
		},
	}
}

func Test_Checker_smallPeriodicCheck(t *testing.T) {
	t.Parallel()

	// denominator of the failed attempt message, see the tryTimeouts list of
	// [Checker.smallPeriodicCheck].
	const smallCheckMaxTries = 10

	testCases := map[string]struct {
		smallCheckType string
		// echoErrs are the ICMP echo errors scripted for the check tries, in order.
		echoErrs []error
		// dnsErrs are the DNS check errors scripted for the check tries, in order.
		dnsErrs []error
		// checkNameExp is the name the failed tries are logged with, and
		// failedAttemptErrs their errors, numbered from 1.
		checkNameExp      string
		failedAttemptErrs []error
		// infoFormat and infoErrExp describe the fallback message expected, if any.
		infoFormat string
		infoErrExp error
		// smallCheckTypeExp is the small check type left once the check returns.
		smallCheckTypeExp string
		icmpNotPermitted  bool
	}{
		"ICMP_echo_success": {
			echoErrs:          []error{nil},
			smallCheckTypeExp: smallCheckICMP,
		},
		"ICMP_echo_timeout_is_retried": {
			echoErrs: []error{
				errors.New("timed out waiting for ICMP echo reply from 1.1.1.1"),
				nil,
			},
			checkNameExp: "ICMP echo",
			failedAttemptErrs: []error{
				errors.New("timed out waiting for ICMP echo reply from 1.1.1.1"),
			},
			smallCheckTypeExp: smallCheckICMP,
		},
		"ICMP_socket_open_not_permitted_falls_back_to_DNS_for_good": {
			echoErrs: []error{fmt.Errorf(
				"listening for ICMP packets: %w: you can try adding NET_RAW capability to resolve this",
				icmp.ErrOpenNotPermitted,
			)},
			dnsErrs:    []error{nil},
			infoFormat: "%s; permanently falling back to %s checks",
			infoErrExp: errors.New("listening for ICMP packets: socket open not permitted: " +
				"you can try adding NET_RAW capability to resolve this"),
			smallCheckTypeExp: smallCheckDNS,
			icmpNotPermitted:  true,
		},
		"ICMP_send_not_permitted_falls_back_to_DNS_until_the_next_start": {
			echoErrs: []error{fmt.Errorf(
				"writing ICMP message to 1.1.1.1: %w", icmp.ErrSendNotPermitted,
			)},
			dnsErrs:           []error{nil},
			infoFormat:        "%s; falling back to %s checks until the next restart of the checker",
			infoErrExp:        errors.New("writing ICMP message to 1.1.1.1: sending not permitted"),
			smallCheckTypeExp: smallCheckDNS,
		},
		"DNS_check_failure_is_retried": {
			smallCheckType: smallCheckDNS,
			dnsErrs: []error{
				errors.New("with DNS server 1.1.1.1:53: dial udp: network is unreachable"),
				nil,
			},
			checkNameExp: "plain DNS over UDP",
			failedAttemptErrs: []error{
				errors.New("with DNS server 1.1.1.1:53: dial udp: network is unreachable"),
			},
			smallCheckTypeExp: smallCheckDNS,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			icmpIPs := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

			echoer := NewMockechoer(ctrl)
			// gomock answers with the oldest expectation not used up yet, so the
			// check tries are scripted in the order they happen.
			for try, echoErr := range testCase.echoErrs {
				ip := icmpIPs[try%len(icmpIPs)]
				echoer.EXPECT().Echo(newCheckContextMatcher(), ip).Return(echoErr)
			}
			dnsClient := NewMockdnsChecker(ctrl)
			for _, dnsErr := range testCase.dnsErrs {
				dnsClient.EXPECT().Check(newCheckContextMatcher()).Return(dnsErr)
			}
			logger := NewMockLogger(ctrl)
			for try, attemptErr := range testCase.failedAttemptErrs {
				logger.EXPECT().Debugf("%s attempt %d/%d failed: %s",
					testCase.checkNameExp, try+1, smallCheckMaxTries,
					newErrorMessageMatcher(attemptErr))
			}
			infoFormat := testCase.infoFormat
			if infoFormat != "" {
				logger.EXPECT().Infof(infoFormat, newErrorMessageMatcher(testCase.infoErrExp),
					"plain DNS over UDP")
			}

			smallCheckType := testCase.smallCheckType
			if smallCheckType == "" {
				smallCheckType = smallCheckICMP
			}
			checker := &Checker{
				echoer:         echoer,
				dnsClient:      dnsClient,
				logger:         logger,
				icmpTargetIPs:  icmpIPs,
				smallCheckType: smallCheckType,
			}

			ctx := context.WithValue(t.Context(), testContextKey{}, testContextValue)

			err := checker.smallPeriodicCheck(ctx)

			assert.Equal(t, testCase.smallCheckTypeExp, checker.smallCheckType)
			if testCase.icmpNotPermitted {
				require.NotNil(t, checker.icmpNotPermitted)
				assert.True(t, *checker.icmpNotPermitted)
			} else {
				assert.Nil(t, checker.icmpNotPermitted)
			}
			assert.NoError(t, err)
		})
	}
}

func Test_Checker_Start(t *testing.T) {
	t.Parallel()

	newListener := func(t *testing.T) net.Listener {
		t.Helper()

		listenConfig := &net.ListenConfig{}
		listener, err := listenConfig.Listen(t.Context(), "tcp4", "localhost:0")
		require.NoError(t, err)
		t.Cleanup(func() {
			err = listener.Close()
			assert.NoError(t, err)
		})
		return listener
	}

	t.Run("ICMP_echo_check_tried_again_after_a_sending_refusal", func(t *testing.T) {
		t.Parallel()

		listener := newListener(t)

		ctrl := gomock.NewController(t)
		echoer := NewMockechoer(ctrl)
		echoer.EXPECT().Reset()

		icmpTargetIPs := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		checker := &Checker{
			dialer:    &net.Dialer{},
			echoer:    echoer,
			dnsClient: NewMockdnsChecker(ctrl),
			logger:    NewMockLogger(ctrl),
			// left by a previous small check refused when sending the echo request.
			smallCheckType: smallCheckDNS,
		}
		checker.SetConfig([]string{listener.Addr().String()}, icmpTargetIPs, smallCheckICMP, false)

		runError, err := checker.Start(t.Context())

		require.NoError(t, err)
		require.NotNil(t, runError)
		assert.Equal(t, smallCheckICMP, checker.smallCheckType)
		err = checker.Stop()
		assert.NoError(t, err)
	})

	t.Run("DNS_check_kept_when_the_ICMP_socket_cannot_be_opened", func(t *testing.T) {
		t.Parallel()

		listener := newListener(t)

		ctrl := gomock.NewController(t)
		echoer := NewMockechoer(ctrl)
		echoer.EXPECT().Reset()

		icmpTargetIPs := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		icmpNotPermitted := new(bool)
		*icmpNotPermitted = true
		checker := &Checker{
			dialer:           &net.Dialer{},
			echoer:           echoer,
			dnsClient:        NewMockdnsChecker(ctrl),
			logger:           NewMockLogger(ctrl),
			icmpNotPermitted: icmpNotPermitted,
		}
		checker.SetConfig([]string{listener.Addr().String()}, icmpTargetIPs, smallCheckICMP, false)

		runError, err := checker.Start(t.Context())

		require.NoError(t, err)
		require.NotNil(t, runError)
		assert.Equal(t, smallCheckDNS, checker.smallCheckType)
		err = checker.Stop()
		assert.NoError(t, err)
	})
}
