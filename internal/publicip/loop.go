package publicip

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/publicip/api"
)

type Loop struct {
	// State
	settings      settings.PublicIP
	settingsMutex sync.RWMutex
	ipData        models.PublicIP
	ipDataMutex   sync.RWMutex
	fetcher       *api.ResilientFetcher
	// Fixed injected objects
	httpClient *http.Client
	logger     Logger
	// Fixed parameters
	puid int
	pgid int
	// Internal channels and locks
	// runCtx is used to detect when the loop has exited
	// when performing an update
	runCtx        context.Context //nolint:containedctx
	runCancel     context.CancelFunc
	runTrigger    chan<- context.Context
	runResult     <-chan error
	updateTrigger chan<- settings.PublicIP
	updatedResult <-chan error
	runDone       <-chan struct{}
	// retryStopTrigger tells the run loop to drop the retry it has pending, the
	// public IP data being cleared by [Loop.ClearData] being what pulls it. The
	// channel is unbuffered, so whoever signals waits for the run loop to be back
	// in its select rather than leaving a token to be picked up later. The wait is
	// short because [Loop.ClearData] calls off the fetch which might be under way
	// first, with fetchCancel below.
	retryStopTrigger chan<- struct{}
	// fetchCancel calls off the fetch the run loop has in hand, when it has one,
	// so the recovery of a connection which went down does not wait for an answer
	// fetched over it. Guarded by fetchMutex.
	fetchCancel context.CancelFunc
	fetchMutex  sync.Mutex
	// Mock functions
	timeNow  func() time.Time
	newTimer func(duration time.Duration) timer
}

func NewLoop(settings settings.PublicIP, puid, pgid int,
	httpClient *http.Client, logger Logger,
) (loop *Loop, err error) {
	fetchers, err := api.New(makeNameTokenPairs(settings.APIs), httpClient)
	if err != nil {
		return nil, fmt.Errorf("creating fetchers: %w", err)
	}

	return &Loop{
		settings:   settings,
		httpClient: httpClient,
		fetcher:    api.NewResilient(fetchers, logger),
		logger:     logger,
		puid:       puid,
		pgid:       pgid,
		timeNow:    time.Now,
		newTimer: func(duration time.Duration) timer {
			return &timeTimer{timer: time.NewTimer(duration)}
		},
	}, nil
}

func makeNameTokenPairs(apis []settings.PublicIPAPI) (nameTokenPairs []api.NameToken) {
	nameTokenPairs = make([]api.NameToken, len(apis))
	for i := range apis {
		nameTokenPairs[i] = api.NameToken{
			Name:  apis[i].Name,
			Token: apis[i].Token,
		}
	}
	return nameTokenPairs
}

func (l *Loop) String() string {
	return "public ip loop"
}

func (l *Loop) Start(_ context.Context) (_ <-chan error, err error) {
	l.runCtx, l.runCancel = context.WithCancel(context.Background())
	runDone := make(chan struct{})
	l.runDone = runDone
	runTrigger := make(chan context.Context)
	l.runTrigger = runTrigger
	runResult := make(chan error)
	l.runResult = runResult
	updateTrigger := make(chan settings.PublicIP)
	l.updateTrigger = updateTrigger
	updatedResult := make(chan error)
	l.updatedResult = updatedResult
	retryStopTrigger := make(chan struct{})
	l.retryStopTrigger = retryStopTrigger

	go l.run(l.runCtx, runDone, runTrigger, runResult, updateTrigger, updatedResult,
		retryStopTrigger)

	return nil, nil //nolint:nilnil
}

func (l *Loop) run(runCtx context.Context, runDone chan<- struct{},
	runTrigger <-chan context.Context, runResult chan<- error,
	updateTrigger <-chan settings.PublicIP, updatedResult chan<- error,
	retryStop <-chan struct{},
) {
	defer close(runDone)

	retries := newRetryState(l.newTimer)
	// Whatever ends the run, no timer is left armed for a failure the run has
	// already dealt with, since nobody stops it once the run goroutine is gone.
	defer retries.stop()

	for {
		var (
			// fetchCtx bounds the fetch: the context of the caller who asked for the
			// information, see [Loop.RunOnce], and the run context when the loop
			// fetches for itself, the retry being dropped by [Loop.ClearData].
			fetchCtx context.Context
			// fetchedResult carries the outcome back to whoever asked for it, and is
			// nil when the retry the loop booked for itself woke it up.
			fetchedResult chan<- error
		)

		select {
		case <-runCtx.Done():
			return
		case fetchCtx = <-runTrigger:
			// Note fetchCtx is canceled if runCtx is canceled.
			fetchedResult = runResult
			// A fetch asked for supersedes the attempt booked for the failure before
			// it, and starts the delays over: the failures of the stretch before say
			// nothing about the fetches to come, whether it ended with a fetch which
			// went through or not.
			retries.stop()
			retries.reset()
		case partialUpdate := <-updateTrigger:
			updatedResult <- l.update(partialUpdate)
			continue
		case <-retryStop:
			// The information has been invalidated, so the attempt booked for the
			// failure before it is not wanted anymore: a fetch is asked for when it is
			// wanted again, see [Loop.RunOnce].
			retries.stop()
			continue
		case <-retries.after:
			// The attempt booked is over, the timer has nothing left to stop.
			retries.timer, retries.after = nil, nil
			fetchCtx = runCtx
		}

		if !*l.settings.Enabled {
			if fetchedResult != nil {
				fetchedResult <- nil
			}
			continue
		}

		// The fetch runs under a cancel handed to [Loop.ClearData]: a connection
		// going down calls it off rather than being waited for, the answer of a fetch
		// made over it being worth nothing.
		fetchCtx, cancelFetch := context.WithCancel(fetchCtx)
		l.setFetchCancel(cancelFetch)
		obtained, err := l.fetchAndStore(fetchCtx)
		// Whether the fetch was called off is read before the cancel below, since
		// every fetch ends with this code canceling the context it handed over.
		calledOff := errors.Is(err, context.Canceled) && fetchCtx.Err() != nil
		cancelFetch()

		switch {
		case err == nil:
			retries.reset()
		case !obtained && !calledOff:
			booked := retries.failure()
			// The delay of the attempt booked belongs to the report, so whoever reads
			// it knows the failure is not the end of the story.
			err = fmt.Errorf("%w - retrying in %s (attempt %d)",
				err, booked.Delay, booked.Attempts)
		}

		if fetchedResult != nil {
			// Whoever asked for this fetch waits for its outcome, whatever the loop
			// does next.
			fetchedResult <- err
			continue
		}
		if err != nil && !calledOff {
			// Nobody asked for this fetch, so nobody else reports its failure.
			l.logger.Error(err.Error())
		}
	}
}

// fetchAndStore fetches the public IP address information, stores it in the
// loop's data and persists it to the file path. It reports whether the
// information was obtained, which tells a failure of the sources apart from a
// failure to write down what they answered.
func (l *Loop) fetchAndStore(ctx context.Context) (obtained bool, err error) {
	result, err := l.fetcher.FetchInfo(ctx, netip.Addr{})
	if err != nil {
		return false, fmt.Errorf("fetching information: %w", err)
	}

	message := "Public IP address is " + result.IP.String()
	message += " (" + result.Country + ", " + result.Region + ", " + result.City +
		" - source: " + l.fetcher.String() + ")"
	l.logger.Info(message)

	l.ipDataMutex.Lock()
	l.ipData = result
	l.ipDataMutex.Unlock()

	filepath := *l.settings.IPFilepath
	err = persistPublicIP(filepath, result.IP.String(), l.puid, l.pgid)
	if err != nil {
		// The information is known and held, and fetching it again cannot repair a
		// file which will not be written, so the run loop books no retry on the
		// strength of it, see [Loop.run].
		return true, fmt.Errorf("persisting public ip address: %w", err)
	}

	return true, nil
}

// setFetchCancel hands over the cancel of the fetch under way.
func (l *Loop) setFetchCancel(cancelFetch context.CancelFunc) {
	l.fetchMutex.Lock()
	defer l.fetchMutex.Unlock()

	l.fetchCancel = cancelFetch
}

// cancelFetch calls off the fetch the run loop has in hand, if it has one. The
// cancel of a fetch already over does nothing, so the run loop is free to leave
// the last one in place until the next fetch takes its place.
func (l *Loop) cancelFetch() {
	l.fetchMutex.Lock()
	cancelFetch := l.fetchCancel
	l.fetchMutex.Unlock()

	if cancelFetch != nil {
		cancelFetch()
	}
}

func (l *Loop) RunOnce(ctx context.Context) (err error) {
	singleRunCtx, singleRunCancel := context.WithCancel(ctx)
	select {
	case l.runTrigger <- singleRunCtx:
	case <-ctx.Done(): // in case writing to run trigger is blocking
		singleRunCancel()
		return ctx.Err()
	}

	select {
	case err = <-l.runResult:
		singleRunCancel()
		return err
	case <-l.runCtx.Done():
		singleRunCancel()
		<-l.runResult
		return l.runCtx.Err()
	}
}

func (l *Loop) UpdateWith(partialUpdate settings.PublicIP) (err error) {
	select {
	case l.updateTrigger <- partialUpdate:
		select {
		case err = <-l.updatedResult:
			return err
		case <-l.runCtx.Done():
			return l.runCtx.Err()
		}
	case <-l.runCtx.Done():
		// loop has been stopped, no update can be done
		return l.runCtx.Err()
	}
}

func (l *Loop) Stop() (err error) {
	l.runCancel()
	<-l.runDone
	return l.ClearData()
}
