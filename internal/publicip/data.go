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
	// The information is not known anymore, so the attempt the loop booked for
	// the failure before it is dropped first: fetching it again is not wanted
	// until a fetch is asked for. The send waits for the run loop to be back in
	// its select, a fetch it already has in hand being the longest it can hold on,
	// and gives up once the run loop is gone, [Loop.Stop] having canceled the run
	// context before calling this.
	//
	// The wait can last as long as that fetch, which the timeout of the HTTP
	// client bounds. It is taken out of the data lock on purpose: the loop stores
	// the answer of the fetch it has in hand under that same lock, so holding it
	// here would have the two wait on each other forever, and would hold up every
	// [Loop.GetData] caller for the length of the fetch. Waiting first is also what
	// makes the clear land after any answer the loop was already storing, so no
	// address outlives the connection which answered it.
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

	return l.persistPublicIP(filepath, "")
}
