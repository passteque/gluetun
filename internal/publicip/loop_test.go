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

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/publicip/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	fetcher    *MockFetcher
	retryTimer *Mocktimer
	ticks      chan time.Time
	address    models.PublicIP
	filepath   string
	// armedDelays is written by the loop goroutine, and read by the test only
	// once the loop is stopped.
	armedDelays []time.Duration
}

// newLoopFixture starts a loop with a single fetcher mock, which answers only
// what the test declares for it, one declaration per fetch: a fetch the loop
// makes on top of them, or one of them missing, is what fails the test. See
// [loopFixture.answers] and [loopFixture.failsWith].
//
// The retry timer is a mock too, which the test fires by hand, so nothing sleeps
// and nothing depends on the speed of the machine.
func newLoopFixture(t *testing.T, ctrl *gomock.Controller, enabled bool) *loopFixture {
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
	// The fetcher is asked its name once, when it is registered below. Each fetch
	// the test makes it answer signs its own name, by [loopFixture.answers] or
	// [loopFixture.failsWith].
	fetcher.EXPECT().String().Return("fake")

	loop, err := NewLoop(settings.PublicIP{
		Enabled:    &enabled,
		IPFilepath: &ipFilepath,
	}, os.Getuid(), os.Getgid(), &http.Client{}, logger)
	require.NoError(t, err)
	loop.fetcher.UpdateFetchers([]api.Fetcher{fetcher})

	fixture := &loopFixture{
		loop:       loop,
		logger:     logger,
		fetcher:    fetcher,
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

// answers declares one fetch giving back the public IP address of the fixture,
// which it signs as the source of it.
func (f *loopFixture) answers() {
	f.fetcher.EXPECT().String().Return("fake")
	f.fetcher.EXPECT().FetchInfo(liveContext{}, netip.Addr{}).Return(f.address, nil)
}

// failsWith declares one fetch answering err, the source of it signed into the
// report the resilient fetcher makes of the failure.
func (f *loopFixture) failsWith(fetchErr error) {
	f.fetcher.EXPECT().String().Return("fake")
	f.fetcher.EXPECT().FetchInfo(liveContext{}, netip.Addr{}).Return(f.address, fetchErr)
}

// hangsUntilCanceled declares one fetch which waits for the context of the fetch
// itself to be called off, and answers with that: what a caller walking away
// does to the request under way. The signal is closed once the request is under
// way, so the test calls it off there rather than by guesswork.
func (f *loopFixture) hangsUntilCanceled(entered chan<- struct{}) {
	f.fetcher.EXPECT().String().Return("fake")
	f.fetcher.EXPECT().FetchInfo(liveContext{}, netip.Addr{}).
		DoAndReturn(func(fetchCtx context.Context, _ netip.Addr) (models.PublicIP, error) {
			close(entered)
			<-fetchCtx.Done()
			return models.PublicIP{}, fmt.Errorf("doing the request: %w", fetchCtx.Err())
		})
}

// hangsUntilReleased declares one fetch which waits for released to be closed,
// and answers with the public IP address then: the loop having the request in
// hand while the test looks at what waiting for it costs.
func (f *loopFixture) hangsUntilReleased(entered chan<- struct{}, released <-chan struct{}) {
	f.fetcher.EXPECT().String().Return("fake")
	f.fetcher.EXPECT().FetchInfo(liveContext{}, netip.Addr{}).
		DoAndReturn(func(_ context.Context, _ netip.Addr) (models.PublicIP, error) {
			close(entered)
			<-released
			return f.address, nil
		})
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
// for the same failure; a fetch the caller walks away from, which is no failure
// of the sources and books nothing; a fetch which answered but could not be
// written down, which is no failure of the sources either and books nothing; and
// no fetch at all when asked to not fetch.
func Test_Loop_RunOnce(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		enabled bool
		// steps drives the loop, and declares what the mocks answer to it. The
		// fetches of the case are declared first, one declaration per fetch, in the
		// order the loop is expected to make them.
		steps func(t *testing.T, fixture *loopFixture)
		// armedDelays is the delay of each attempt the loop booked, in order.
		armedDelays []time.Duration
	}{
		"retry": {
			enabled: true,
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				fixture.failsWith(errTest)
				fixture.failsWith(errTest)
				fixture.answers()
				fixture.failsWith(errTest)
				fixture.answers()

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
		"canceled_by_the_caller": {
			enabled: true,
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				// The caller walks away while its fetch is under way, which cuts the
				// request short. No source failed, so nothing is booked for it: no armed
				// delay below, and a timer armed is a mock called without expectation.
				entered := make(chan struct{})
				fixture.hangsUntilCanceled(entered)

				callerCtx, cancel := context.WithCancel(t.Context())
				answered := make(chan error)
				go func() { answered <- fixture.loop.RunOnce(callerCtx) }()
				expectWait(t, entered, "the fetch to be under way")
				cancel()

				var err error
				select {
				case err = <-answered:
				case <-hangContext(t).Done():
					t.Fatal("timed out waiting for RunOnce to answer the cancellation")
				}
				assert.ErrorIs(t, err, context.Canceled)
				// A delay only rides along with a failure the loop booked for.
				assert.NotContains(t, err.Error(), "retrying in")
			},
		},
		"file_write_fails": {
			enabled: true,
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				// The sources answer and the file will not take it: asking the sources
				// again cannot repair a filesystem, so the loop reports it and books
				// nothing - no armed delay below, and a timer armed is a mock called
				// without expectation.
				require.NoError(t, os.Mkdir(fixture.filepath, 0o755))
				fixture.answers()
				fixture.logger.EXPECT().Info(fixture.successMessage())

				// Bounded, since a loop which booked a retry here never answers the fetch
				// it was asked for: the wait below would otherwise hang the package.
				answered := make(chan error)
				go func() { answered <- fixture.loop.RunOnce(t.Context()) }()

				var err error
				select {
				case err = <-answered:
				case <-hangContext(t).Done():
					t.Fatal("timed out waiting for RunOnce, which says a retry was booked")
				}
				require.ErrorContains(t, err, "persisting public ip address")
				// The information is known and held all the same: whoever asks the loop
				// what it knows is better served by the answer than by nothing.
				assert.Equal(t, fixture.address, fixture.loop.GetData())

				// Out of the way again, so the stop ending the test can write the file it
				// writes there.
				require.NoError(t, os.Remove(fixture.filepath))
			},
		},
		"supersedes_the_pending_retry": {
			enabled: true,
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				fixture.failsWith(errTest)
				fixture.answers()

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
			fixture := newLoopFixture(t, ctrl, testCase.enabled)
			testCase.steps(t, fixture)

			require.NoError(t, fixture.loop.Stop())
			assert.Equal(t, testCase.armedDelays, fixture.armedDelays)
		})
	}
}

// Test_Loop_ClearData checks the information forgotten drops the attempt the
// loop has pending with it: the information not being wanted anymore, fetching
// it again is not wanted either. It also checks the clear neither waits for a
// fetch under way nor holds up whoever asks the loop what it knows: the fetch is
// called off, and no lock is taken across the wait.
//
// The clear of a loop with nothing pending is here too, the case where the wait
// has nothing to cut short.
func Test_Loop_ClearData(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// steps drives the loop, and declares what the mocks answer to it. The
		// fetches of the case are declared first, one declaration per fetch.
		steps func(t *testing.T, fixture *loopFixture)
		// armedDelays is the delay of each attempt the loop booked, in order.
		armedDelays []time.Duration
	}{
		"stops_the_pending_retry": {
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				fixture.failsWith(errTest)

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
		"cuts_short_the_fetch_in_hand": {
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				// The clear arrives while a request is under way, on a connection which
				// went down: the answer of that request is worth nothing, and waiting for
				// it here would hold up the recovery of the connection for as long as the
				// request takes. The request below never ends by itself, so the clear
				// coming back is the assertion, and no armed delay below says the fetch
				// called off booked nothing.
				entered := make(chan struct{})
				fixture.hangsUntilCanceled(entered)

				callerCtx, cancel := context.WithCancel(t.Context())
				defer cancel()
				answered := make(chan error)
				go func() { answered <- fixture.loop.RunOnce(callerCtx) }()
				expectWait(t, entered, "the fetch to be under way")

				cleared := make(chan error)
				go func() { cleared <- fixture.loop.ClearData() }()

				select {
				case err := <-cleared:
					require.NoError(t, err)
				case <-hangContext(t).Done():
					t.Fatal("timed out waiting for the clear to call the fetch off")
				}
				select {
				case err := <-answered:
					assert.ErrorIs(t, err, context.Canceled)
				case <-hangContext(t).Done():
					t.Fatal("timed out waiting for RunOnce to answer the fetch called off")
				}
				assert.Equal(t, models.PublicIP{}, fixture.loop.GetData())
			},
		},
		"keeps_answering_while_the_clear_waits": {
			steps: func(t *testing.T, fixture *loopFixture) {
				t.Helper()

				fixture.answers()
				entered := make(chan struct{})
				released := make(chan struct{})
				fixture.hangsUntilReleased(entered, released)
				fixture.logger.EXPECT().Info(fixture.successMessage()).Times(2)

				require.NoError(t, fixture.loop.RunOnce(t.Context()))
				assert.Equal(t, fixture.address, fixture.loop.GetData())

				fetched := make(chan error)
				go func() { fetched <- fixture.loop.RunOnce(t.Context()) }()
				expectWait(t, entered, "the second fetch to be under way")

				cleared := make(chan error)
				go func() { cleared <- fixture.loop.ClearData() }()

				// Whoever asks the loop what it knows keeps being answered while the
				// clear waits for the fetch in hand. Made under the data lock, the send
				// asking the loop to stop would leave the loop unable to store the answer
				// it is about to get, and the two would wait on each other forever.
				answered := make(chan models.PublicIP)
				go func() { answered <- fixture.loop.GetData() }()
				select {
				case data := <-answered:
					assert.Equal(t, fixture.address, data)
				case <-hangContext(t).Done():
					t.Fatal("GetData waited on the clear: the send holds the data lock")
				}

				close(released)
				select {
				case err := <-fetched:
					require.NoError(t, err)
				case <-hangContext(t).Done():
					t.Fatal("timed out waiting for the fetch in hand to answer")
				}
				select {
				case err := <-cleared:
					require.NoError(t, err)
				case <-hangContext(t).Done():
					t.Fatal("timed out waiting for the clear to be done")
				}

				// The clear lands after the answer the loop was storing, so no address
				// outlives the connection which answered it.
				assert.Equal(t, models.PublicIP{}, fixture.loop.GetData())
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			fixture := newLoopFixture(t, ctrl, true)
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
