package vpn

import (
	"context"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/models"
)

func (l *Loop) GetStatus() (status models.LoopStatus) {
	return l.statusManager.GetStatus()
}

func (l *Loop) ApplyStatus(ctx context.Context, status models.LoopStatus) (
	outcome string, err error,
) {
	if status == constants.Stopped {
		l.cancelPendingRestart()
	}
	outcome, err = l.statusManager.ApplyStatus(ctx, status)
	if status == constants.Stopped || outcome != "already "+constants.Running.String() {
		l.cancelPendingRestart()
	}
	return outcome, err
}
