package loopstate

import (
	"context"
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_State_ApplyStatus(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		existingStatus  models.LoopStatus
		requestedStatus models.LoopStatus
		cancelContext   bool
		// reactsToSignal makes the loop take the signal ApplyStatus sends and
		// reply to it. It is left unset when no signal must be sent: since the
		// channels are unbuffered and nothing reads them, ApplyStatus would
		// block forever without listening on the context.
		reactsToSignal func(start chan struct{}, running chan models.LoopStatus,
			stop chan struct{}, stopped chan struct{})
		wantOutcome string
		wantErr     error
		wantStatus  models.LoopStatus
	}{
		"running_from_stopped": {
			existingStatus:  constants.Stopped,
			requestedStatus: constants.Running,
			reactsToSignal: func(start chan struct{}, running chan models.LoopStatus,
				_ chan struct{}, _ chan struct{},
			) {
				go func() {
					<-start
					running <- constants.Running
				}()
			},
			wantOutcome: "running",
			wantStatus:  constants.Running,
		},
		"running_from_completed": {
			existingStatus:  constants.Completed,
			requestedStatus: constants.Running,
			reactsToSignal: func(start chan struct{}, running chan models.LoopStatus,
				_ chan struct{}, _ chan struct{},
			) {
				go func() {
					<-start
					running <- constants.Running
				}()
			},
			wantOutcome: "running",
			wantStatus:  constants.Running,
		},
		"stopped_from_running": {
			existingStatus:  constants.Running,
			requestedStatus: constants.Stopped,
			reactsToSignal: func(_ chan struct{}, _ chan models.LoopStatus,
				stop chan struct{}, stopped chan struct{},
			) {
				go func() {
					<-stop
					stopped <- struct{}{}
				}()
			},
			wantOutcome: "stopped",
			wantStatus:  constants.Stopped,
		},
		"running_from_stopped_canceled_before_signal": {
			existingStatus:  constants.Stopped,
			requestedStatus: constants.Running,
			cancelContext:   true,
			wantErr:         context.Canceled,
			wantStatus:      constants.Stopped,
		},
		"stopped_from_running_canceled_before_signal": {
			existingStatus:  constants.Running,
			requestedStatus: constants.Stopped,
			cancelContext:   true,
			wantErr:         context.Canceled,
			wantStatus:      constants.Running,
		},
		"running_when_already_running": {
			existingStatus:  constants.Running,
			requestedStatus: constants.Running,
			wantOutcome:     "already running",
			wantStatus:      constants.Running,
		},
		"stopped_when_already_stopped": {
			existingStatus:  constants.Stopped,
			requestedStatus: constants.Stopped,
			wantOutcome:     "already stopped",
			wantStatus:      constants.Stopped,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			start := make(chan struct{})
			running := make(chan models.LoopStatus)
			stop := make(chan struct{})
			stopped := make(chan struct{})
			state := New(testCase.existingStatus, start, running, stop, stopped)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if testCase.cancelContext {
				cancel()
			}
			if testCase.reactsToSignal != nil {
				testCase.reactsToSignal(start, running, stop, stopped)
			}

			outcome, err := state.ApplyStatus(ctx, testCase.requestedStatus)

			if testCase.wantErr != nil {
				require.ErrorIs(t, err, testCase.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, testCase.wantOutcome, outcome)
			assert.Equal(t, testCase.wantStatus, state.GetStatus())
		})
	}
}
