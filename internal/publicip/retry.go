package publicip

import (
	"time"

	"github.com/qdm12/gluetun/internal/backoff"
)

// retryState is where the run loop books the failures at fetching the public IP
// information: a [backoff.State] holds the delays, and the timer of the loop
// holds the retry pending. The channel of that timer is nil when there is
// nothing pending, so the select of the run loop ignores that case.
//
// Unlike port forwarding, the failures never run out. An attempt booked by a
// failure is the only way the information comes back on its own, so a long
// stretch of failures is worth waiting out rather than giving up on.
type retryState struct {
	timer    timer
	after    <-chan time.Time
	backoff  *backoff.State
	newTimer func(duration time.Duration) timer
}

func newRetryState(newTimer func(duration time.Duration) timer) retryState {
	// Delay before the next attempt following a failure, doubled up to the
	// maximum below. The first failure often follows a fetch attempted while the
	// network is not carrying traffic reliably yet, and the same fetch succeeds
	// a moment later.
	const initialDelay = 10 * time.Second
	// Delay the doubling stops at, so a set of API servers answering nothing is
	// not knocked at more than once every five minutes.
	const maximumDelay = 5 * time.Minute
	const neverGiveUp = 0
	return retryState{
		backoff:  backoff.New(initialDelay, maximumDelay, neverGiveUp),
		newTimer: newTimer,
	}
}

// reset forgets the failures booked so far, which [Loop.RunOnce] does: a fetch
// asked for is a fresh chance, and the attempts to come are worth the initial
// delay again rather than what a previous stretch of failures worked up to.
func (s *retryState) reset() {
	s.backoff.Reset()
}

// stop drops the attempt pending, which [Loop.RunOnce] does (it supersedes the
// attempt scheduled for the failure before it) and [Loop.ClearData] does (the
// information having been invalidated, fetching it again is not wanted until it
// is asked for).
func (s *retryState) stop() {
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer, s.after = nil, nil
}

// failure books one consecutive failure and arms the attempt the backoff finds
// it worth, with the delay that attempt is given.
func (s *retryState) failure() (booked backoff.Failure) {
	// Whatever this failure is worth, the attempt pending is off: the one below
	// takes over, and leaving the previous armed would fetch twice for it.
	s.stop()
	booked = s.backoff.Failure()
	s.timer = s.newTimer(booked.Delay)
	s.after = s.timer.C()
	return booked
}

// timeTimer is the [time.Timer] implementation of the [timer] interface.
type timeTimer struct {
	timer *time.Timer
}

func (t *timeTimer) C() <-chan time.Time { return t.timer.C }

func (t *timeTimer) Stop() { t.timer.Stop() }
