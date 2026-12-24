package publicip

import "github.com/qdm12/gluetun/internal/models"

// GetData returns the public IP data obtained from the last
// fetch. It is notably used by the HTTP control server.
func (l *Loop) GetData() (data models.PublicIP) {
	l.ipDataMutex.RLock()
	defer l.ipDataMutex.RUnlock()
	return l.ipData
}

// ClearData is used when the VPN connection goes down
// and the public IP is not known anymore.
func (l *Loop) ClearData() (err error) {
	// A fetch under way is called off first. It is being made over a connection
	// which went down, so its answer is not wanted anymore, and waiting for it
	// here would hold up the recovery of that connection for as long as the request
	// takes - measured in tens of seconds, since each source is given 15s and the
	// HTTP client behind it 35s.
	l.cancelFetch()

	// The information not being known anymore, the attempt the loop booked for the
	// failure before it is dropped with it: fetching again is not wanted until a
	// fetch is asked for. The send waits for the run loop to be back in its select,
	// and gives up once the run loop is gone, [Loop.Stop] having canceled the run
	// context before calling this. It is taken out of the data lock on purpose: the
	// loop stores the answer of a fetch under that same lock, so holding it here
	// would have the two wait on each other forever, and would hold up every
	// [Loop.GetData] caller. Waiting first is also what makes the clear land after
	// any answer the loop was already storing, so no address outlives the connection
	// which answered it.
	select {
	case l.retryStopTrigger <- struct{}{}:
	case <-l.runCtx.Done():
	}

	l.ipDataMutex.Lock()
	defer l.ipDataMutex.Unlock()
	l.ipData = models.PublicIP{}

	l.settingsMutex.RLock()
	filepath := *l.settings.IPFilepath
	l.settingsMutex.RUnlock()

	return persistPublicIP(filepath, "", l.puid, l.pgid)
}
