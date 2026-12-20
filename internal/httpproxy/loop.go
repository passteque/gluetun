package httpproxy

import (
	"context"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/httpproxy/state"
	"github.com/qdm12/gluetun/internal/loopstate"
	"github.com/qdm12/gluetun/internal/models"
)

type Loop struct {
	statusManager *loopstate.State
	state         *state.State
	// Other objects
	logger Logger
	// Internal channels and locks
	running       chan models.LoopStatus
	stop, stopped chan struct{}
	start         chan struct{}
	userTrigger   bool
	backoffTime   time.Duration
	// listeningAddress is the address of the current run's server, set once
	// addressSet is closed. Each run of the loop resets both, so a restart
	// does not return the previous server's address.
	listeningAddress string
	addressSet       chan struct{}
	addressMutex     sync.Mutex
}

const defaultBackoffTime = 10 * time.Second

func NewLoop(logger Logger, settings settings.HTTPProxy) *Loop {
	start := make(chan struct{})
	running := make(chan models.LoopStatus)
	stop := make(chan struct{})
	stopped := make(chan struct{})

	statusManager := loopstate.New(constants.Stopped,
		start, running, stop, stopped)
	state := state.New(statusManager, settings)

	return &Loop{
		statusManager: statusManager,
		state:         state,
		logger:        logger,
		start:         start,
		running:       running,
		stop:          stop,
		stopped:       stopped,
		userTrigger:   true,
		backoffTime:   defaultBackoffTime,
		addressSet:    make(chan struct{}),
	}
}

// GetAddress obtains the address the HTTP proxy server of the current run
// is listening on. It blocks until that server listens, or fails to
// listen, in which case it returns the empty string.
func (l *Loop) GetAddress() string {
	l.addressMutex.Lock()
	addressSet := l.addressSet
	l.addressMutex.Unlock()
	<-addressSet
	l.addressMutex.Lock()
	defer l.addressMutex.Unlock()
	return l.listeningAddress
}

// resetAddress forgets the address of the previous run. It only makes a new
// addressSet once the previous one has been closed by [Loop.setAddress], so
// that a [Loop.GetAddress] call waiting on it is not waiting forever.
func (l *Loop) resetAddress() {
	l.addressMutex.Lock()
	defer l.addressMutex.Unlock()

	l.listeningAddress = ""
	select {
	case <-l.addressSet:
		l.addressSet = make(chan struct{})
	default:
	}
}

func (l *Loop) setAddress(address string) {
	l.addressMutex.Lock()
	defer l.addressMutex.Unlock()
	l.listeningAddress = address
	close(l.addressSet)
}

func (l *Loop) logAndWait(ctx context.Context, err error) {
	l.logger.Error(err.Error())
	l.logger.Info("retrying in " + l.backoffTime.String())
	timer := time.NewTimer(l.backoffTime)
	l.backoffTime *= 2
	select {
	case <-timer.C:
	case <-ctx.Done():
		if !timer.Stop() {
			<-timer.C
		}
	}
}
