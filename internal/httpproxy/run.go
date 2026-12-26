package httpproxy

import (
	"context"

	"github.com/qdm12/gluetun/internal/constants"
)

// Run runs the loop, waiting for a start signal before running a server and
// setting the listening address, and stopping the server when the context is
// done. The first start always comes from [Loop.ApplyStatus].
func (l *Loop) Run(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	select {
	case <-l.start:
	case <-ctx.Done():
		return
	}

	for ctx.Err() == nil {
		l.resetAddress()
		runCtx, runCancel := context.WithCancel(ctx)

		settings := l.state.GetSettings()
		server := New(runCtx, settings.ListeningAddress, l.logger,
			*settings.Stealth, *settings.Log, *settings.User,
			*settings.Password, settings.ReadHeaderTimeout, *settings.ReadTimeout)

		errorCh := make(chan error)
		go server.Run(runCtx, errorCh)
		l.setAddress(server.GetAddress())

		// TODO stable timer, check Shadowsocks
		if l.userTrigger {
			l.running <- constants.Running
			l.userTrigger = false
		} else {
			l.backoffTime = defaultBackoffTime
			l.statusManager.SetStatus(constants.Running)
		}

		stayHere := true
		stopped := false
		for stayHere {
			select {
			case <-ctx.Done():
				runCancel()
				<-errorCh
				close(errorCh)
				return
			case <-l.start:
				l.userTrigger = true
				l.logger.Info("starting")
				runCancel()
				<-errorCh
				close(errorCh)
				stayHere = false
			case <-l.stop:
				l.userTrigger = true
				l.logger.Info("stopping")
				runCancel()
				<-errorCh
				close(errorCh)
				l.stopped <- struct{}{}
				stopped = true
				stayHere = false
			case err := <-errorCh:
				close(errorCh)
				if err == nil {
					// The server stopped because the run context was
					// canceled, which races with the context done case
					// above: behave like that case and exit.
					runCancel()
					return
				}
				l.statusManager.SetStatus(constants.Crashed)
				l.logAndWait(ctx, err)
				stayHere = false
			}
		}
		runCancel() // repetition for linter only

		if stopped {
			// No server is running anymore: wait for a new start signal
			// before running another one, or exit on context cancellation.
			select {
			case <-l.start:
				l.userTrigger = true
				l.logger.Info("starting")
			case <-ctx.Done():
				return
			}
		}
	}
}
