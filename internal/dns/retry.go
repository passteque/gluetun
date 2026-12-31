package dns

import "time"

// Delay before retrying the initial block list download after a failure.
// The first failure often follows a download attempted while the VPN tunnel
// is not carrying traffic reliably yet, and the download succeeds a moment
// later. It doubles up to [maximumBlockListRetryDelay].
const initialBlockListRetryDelay = 10 * time.Second

// Delay the doubling of [initialBlockListRetryDelay] stops at.
const maximumBlockListRetryDelay = 5 * time.Minute

// The block list download retries until it succeeds, so the failures never run
// out while the VPN tunnel is up.
const neverGiveUp = 0

// timeTimer is the [time.Timer] implementation of the [timer] interface.
type timeTimer struct {
	timer *time.Timer
}

func (t *timeTimer) C() <-chan time.Time { return t.timer.C }

func (t *timeTimer) Stop() { t.timer.Stop() }
