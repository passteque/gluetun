package publicip

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/publicip/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

var errTest = errors.New("network down")

// The delay the loop arms each attempt of its own with, doubled after every
// failure and started over once a fetch has gone through.
const firstRetryDelay = 10 * time.Second

const secondRetryDelay = 20 * time.Second

// hangContext returns a context canceled shortly after a wait started, so a
// loop wedged by a bug fails with a clear message instead of hanging the whole
// package until the go test timeout.
func hangContext(t *testing.T) context.Context {
	t.Helper()
	const hangTimeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), hangTimeout)
	t.Cleanup(cancel)
	return ctx
}

func expectWait(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-hangContext(t).Done():
		t.Fatalf("timed out waiting for %s", description)
	}
}

// expectTick makes an attempt of the loop happen. The loop waits on the channel
// of a mock timer, so the send only succeeds once the loop is parked on it, and
// the retry is ordered by the test rather than by the clock.
func expectTick(t *testing.T, ticks chan<- time.Time) {
	t.Helper()
	select {
	case ticks <- time.Now():
	case <-hangContext(t).Done():
		t.Fatal("timed out waiting for the loop to wait on the retry timer")
	}
}

// expectIdle brings the loop back to its select: the update is empty, so it
// changes nothing, and answering it means the loop has nothing left in hand -
// what makes it safe to read what the step before left behind.
func expectIdle(t *testing.T, loop *Loop) {
	t.Helper()
	require.NoError(t, loop.UpdateWith(settings.PublicIP{}))
}

// liveContext matches the context a fetch runs with. The loop makes one per
// fetch, from the context of the caller or from its own run context, so no test
// can name it in advance; all that matters is it has not been canceled, a
// canceled context being a fetch nobody waits for.
type liveContext struct{}

func (liveContext) Matches(argument any) bool {
	fetchCtx, ok := argument.(context.Context)
	return ok && fetchCtx.Err() == nil
}

func (liveContext) String() string { return "a context not canceled yet" }

// loopFixture gathers a loop with a single fetcher mock, the retry timer the
// test owns, and the delays the loop armed its attempts with.
type loopFixture struct {
	loop       *Loop
	logger     *MockLogger
	retryTimer *Mocktimer
	ticks      chan time.Time
	address    models.PublicIP
	filepath   string
	// armedDelays is written by the loop goroutine, and read by the test only
	// once the loop is stopped.
	armedDelays []time.Duration
}

// newLoopFixture starts a loop with a single fetcher mock answering the errors
// given, one per fetch and in order, a nil error being a success. The mock is
// expected to be called exactly as many times as there are errors, so a fetch
// the loop makes on top of them, or one missing, is what fails the test.
//
// The retry timer is a mock too, which the test fires by hand, so nothing sleeps
// and nothing depends on the speed of the machine.
func newLoopFixture(t *testing.T, ctrl *gomock.Controller, enabled bool, errs ...error) *loopFixture {
	t.Helper()

	address := models.PublicIP{
		IP:      netip.MustParseAddr("1.2.3.4"),
		Country: "FR",
		Region:  "IDF",
		City:    "Paris",
	}
	ipFilepath := filepath.Join(t.TempDir(), "ip")

	logger := NewMockLogger(ctrl)
	fetcher := NewMockFetcher(ctrl)
	// The fetcher is asked its name once when it is registered below, and once
	// per fetch: to sign the error of a failure, or to name the source of a
	// success.
	fetcher.EXPECT().String().Return("fake").Times(1 + len(errs))
	for _, fetchErr := range errs {
		fetcher.EXPECT().FetchInfo(liveContext{}, netip.Addr{}).
			Return(address, fetchErr)
	}

	loop, err := NewLoop(settings.PublicIP{
		Enabled:    &enabled,
		IPFilepath: &ipFilepath,
	}, os.Getuid(), os.Getgid(), &http.Client{}, logger)
	require.NoError(t, err)
	loop.fetcher.UpdateFetchers([]api.Fetcher{fetcher})

	fixture := &loopFixture{
		loop:       loop,
		logger:     logger,
		retryTimer: NewMocktimer(ctrl),
		ticks:      make(chan time.Time),
		address:    address,
		filepath:   ipFilepath,
	}
	// The factory runs on the loop goroutine, so the delay it is called with is
	// recorded here and compared once the loop is stopped, rather than asserted
	// from a goroutine the test does not control.
	loop.newTimer = func(duration time.Duration) timer {
		fixture.armedDelays = append(fixture.armedDelays, duration)
		return fixture.retryTimer
	}

	_, err = loop.Start(t.Context())
	require.NoError(t, err)
	// Stopped even when an assertion below fails this goroutine and leaves the
	// loop running: the run context would stay alive with nobody to stop it, and
	// the test would hang until the test binary times out. A second stop is a
	// no-op.
	t.Cleanup(func() { _ = loop.Stop() })

	return fixture
}

// failureMessage is the error a failed fetch answers with, the delay of the
// attempt the loop booked being part of it, so whoever reads it knows the
// failure is not the end of the story.
func failureMessage(delay time.Duration, attempt uint) string {
	return fmt.Sprintf("fetching information: all fetchers failed: fake: network down"+
		" - retrying in %s (attempt %d)", delay, attempt)
}

// successMessage is the log line a fetch answering the public IP address is
// followed by.
func (f *loopFixture) successMessage() string {
	return "Public IP address is " + f.address.IP.String() +
		" (" + f.address.Country + ", " + f.address.Region + ", " + f.address.City +
		" - source: fake)"
}

// Test_Loop_RunOnce checks the public IP information fetched on demand: an
// attempt the loop books for itself after a failure, the delay of which doubles
// up to a maximum and starts over once a fetch has gone through; a fetch asked
// for which drops the attempt pending, so the information is never fetched twice
// for the same failure; and no fetch at all when asked to not fetch.
func Test_Loop_RunOnce(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		enabled bool
		// errs is the outcome of each fetch the loop makes, in order, a nil error
		// being a success. Their number is the number of fetches the loop is
		// expected to make.
		errs []error
		// steps drives the loop, and declares what the mocks answer to it.
		steps func(t *testing.T, fixture *loopFixture)
		// armedDelays is the delay of each attempt the loop booked, in order.
		armedDelays []time.Duration
	}{
		"retry": {
			enabled: true,
			errs:    []error{errTest, errTest, nil, errTest, nil},
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				// Three attempts are booked, and only the first failure of each
				// stretch has someone to report to, the caller of RunOnce: the
				// failure of an attempt of the loop itself is logged by the loop.
				fixture.retryTimer.EXPECT().C().Return(fixture.ticks).Times(3)
				fixture.retryTimer.EXPECT().Stop()
				fixture.logger.EXPECT().Info(fixture.successMessage()).Times(2)
				fixture.logger.EXPECT().Error(failureMessage(secondRetryDelay, 2))

				err := fixture.loop.RunOnce(t.Context())
				require.ErrorContains(t, err, failureMessage(firstRetryDelay, 1))

				// The attempt the loop booked for itself, which fails and books a
				// longer delay.
				expectTick(t, fixture.ticks)
				expectIdle(t, fixture.loop)

				// The last attempt of the loop, which goes through this time.
				expectTick(t, fixture.ticks)
				expectIdle(t, fixture.loop)
				assert.Equal(t, fixture.address, fixture.loop.GetData())
				contents, err := os.ReadFile(fixture.filepath)
				require.NoError(t, err)
				assert.Equal(t, "1.2.3.4", string(contents))

				// A fresh connection is a fresh chance, so the delays start over
				// rather than carry on from the 20s the outage above worked up to.
				err = fixture.loop.RunOnce(t.Context())
				require.ErrorContains(t, err, failureMessage(firstRetryDelay, 1))

				err = fixture.loop.RunOnce(t.Context())
				require.NoError(t, err)
			},
			armedDelays: []time.Duration{
				firstRetryDelay, secondRetryDelay, firstRetryDelay,
			},
		},
		"supersedes_the_pending_retry": {
			enabled: true,
			errs:    []error{errTest, nil},
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				stopped := make(chan struct{})
				fixture.retryTimer.EXPECT().C().Return(fixture.ticks)
				// Stopping the attempt pending is what the test waits on below, so
				// the drop is ordered by the loop rather than by the clock.
				fixture.retryTimer.EXPECT().Stop().DoAndReturn(func() { close(stopped) })
				fixture.logger.EXPECT().Info(fixture.successMessage())

				err := fixture.loop.RunOnce(t.Context())
				require.ErrorContains(t, err, failureMessage(firstRetryDelay, 1))

				// A fetch asked for again, before the attempt pending fired. The two
				// fetches expected, and no more, is what tells the attempt pending
				// dropped rather than went off behind the new fetch.
				err = fixture.loop.RunOnce(t.Context())
				require.NoError(t, err)
				expectWait(t, stopped,
					"the attempt pending to be dropped by the fetch asked for")
				expectIdle(t, fixture.loop)
				assert.Equal(t, fixture.address, fixture.loop.GetData())
			},
			armedDelays: []time.Duration{firstRetryDelay},
		},
		"disabled": {
			enabled: false,
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				// No fetch is expected, and one happening is what fails the test.
				err := fixture.loop.RunOnce(t.Context())
				require.NoError(t, err)
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			fixture := newLoopFixture(t, ctrl, testCase.enabled, testCase.errs...)
			testCase.steps(t, fixture)

			require.NoError(t, fixture.loop.Stop())
			assert.Equal(t, testCase.armedDelays, fixture.armedDelays)
		})
	}
}

// Test_Loop_ClearData checks the information forgotten drops the attempt the
// loop has pending with it: the information not being wanted anymore, fetching
// it again is not wanted either.
func Test_Loop_ClearData(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// errs is the outcome of each fetch the loop makes before the clear, a nil
		// error being a success. Their number is the number of fetches the loop is
		// expected to make.
		errs  []error
		steps func(t *testing.T, fixture *loopFixture)
		// armedDelays is the delay of each attempt the loop booked, in order.
		armedDelays []time.Duration
	}{
		"stops_the_pending_retry": {
			errs: []error{errTest},
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				stopped := make(chan struct{})
				fixture.retryTimer.EXPECT().C().Return(fixture.ticks)
				// Stopping the attempt pending is what the test waits on, so nothing
				// about the clear depends on the clock.
				fixture.retryTimer.EXPECT().Stop().DoAndReturn(func() { close(stopped) })

				err := fixture.loop.RunOnce(t.Context())
				require.ErrorContains(t, err, failureMessage(firstRetryDelay, 1))

				// Cleared from a goroutine of its own: the send asking the loop to drop
				// the attempt waits for the loop to be back in its select, so a signal
				// lost is reported by the timeout below rather than by the test hanging
				// there. The goroutine stays parked when the test fails, which is
				// harmless since the test binary exits with it.
				cleared := make(chan error)
				go func() { cleared <- fixture.loop.ClearData() }()
				expectWait(t, stopped, "the attempt pending to be dropped")
				require.NoError(t, <-cleared)

				// Back through the loop select, so the clear is all the loop made of the
				// failure: a second fetch would tell the same story, the mock being
				// expected only once.
				expectIdle(t, fixture.loop)
				assert.Equal(t, models.PublicIP{}, fixture.loop.GetData())
			},
			armedDelays: []time.Duration{firstRetryDelay},
		},
		"nothing_pending": {
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				// No attempt pending, so no retry timer expected to be stopped, and
				// one being is what fails the test.
				require.NoError(t, fixture.loop.ClearData())
				assert.Equal(t, models.PublicIP{}, fixture.loop.GetData())
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			fixture := newLoopFixture(t, ctrl, true, testCase.errs...)
			testCase.steps(t, fixture)

			// The information cleared is not known anymore, and the file written to
			// say so is empty: a loop started again after this reads nothing, and does
			// not publish the address of a connection which is gone.
			contents, err := os.ReadFile(fixture.filepath)
			require.NoError(t, err)
			assert.Empty(t, string(contents))

			require.NoError(t, fixture.loop.Stop())
			assert.Equal(t, testCase.armedDelays, fixture.armedDelays)
		})
	}
}
