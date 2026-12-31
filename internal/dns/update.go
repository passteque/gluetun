package dns

import (
	"context"
	"fmt"
	"time"

	"github.com/qdm12/dns/v2/pkg/blockbuilder"
	"github.com/qdm12/dns/v2/pkg/middlewares/filter/update"
	"github.com/qdm12/gluetun/internal/configuration/settings"
)

const (
	defaultBlockListRetryInitial = 5 * time.Second
	defaultBlockListRetryMax     = time.Minute
)

// OnInternet drops the connections to the upstream resolvers made through the
// previous VPN tunnel, starts downloading the block lists the first time it is
// called, and logs the DNS resolvers detected through the network. The last two
// need the network to be reachable, which is why the caller calls it once it has
// internet connectivity. The status of the DNS server is not looked at: the block
// lists are kept in the filter, which is shared with the server, so they are used
// as soon as the server runs. Once loaded, the block lists are refreshed by
// RunRestartTicker every update period, and are left untouched when the update
// period is 0.
func (l *Loop) OnInternet(ctx context.Context) {
	dialer := l.dialer.Load()
	if dialer != nil {
		err := dialer.renew()
		if err != nil {
			l.logger.Warn("renewing connections to upstream resolvers: " + err.Error())
		}
	}

	settings := l.GetSettings()
	if *settings.ServerEnabled && !l.listsLoaded.Load() {
		go l.loadBlockLists(ctx)
	}

	l.checkResolvers(ctx, *settings.ResolversCheck)
}

func (l *Loop) loadBlockLists(ctx context.Context) {
	retryInterval := l.updateRetry
	if retryInterval <= 0 {
		retryInterval = defaultBlockListRetryInitial
	}
	retryMax := l.updateRetryMax
	if retryMax <= 0 {
		retryMax = defaultBlockListRetryMax
	}

	for {
		if ctx.Err() != nil || l.listsLoaded.Load() {
			return
		}

		settings := l.GetSettings()
		if !*settings.ServerEnabled {
			return
		}

		err := l.updateFiles(ctx, settings)
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			return
		}

		l.logger.Warn("downloading block lists failed, retrying in " +
			retryInterval.String() + ": " + err.Error())
		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if retryInterval < retryMax {
			retryInterval *= 2
			if retryInterval > retryMax {
				retryInterval = retryMax
			}
		}
	}
}

func (l *Loop) updateFiles(ctx context.Context, settings settings.DNS) (err error) {
	l.updateMutex.Lock()
	defer l.updateMutex.Unlock()

	if *settings.Blacklist.BlockMalicious || *settings.Blacklist.BlockAds {
		l.logger.Info("downloading hostnames and IP block lists")
	}
	blacklistSettings := settings.Blacklist.ToBlockBuilderSettings(l.client)

	blockBuilder, err := blockbuilder.New(blacklistSettings)
	if err != nil {
		return fmt.Errorf("creating block builder: %w", err)
	}

	result := blockBuilder.BuildAll(ctx)
	for _, resultErr := range result.Errors {
		if err != nil {
			err = fmt.Errorf("%w, %w", err, resultErr)
			continue
		}
		err = resultErr
	}

	if err != nil {
		return err
	}

	updateSettings := update.Settings{
		IPs:        result.BlockedIPs,
		IPPrefixes: result.BlockedIPPrefixes,
	}
	updateSettings.BlockHostnames(result.BlockedHostnames)
	err = l.filter.Update(updateSettings)
	if err != nil {
		return fmt.Errorf("updating filter: %w", err)
	}

	l.listsLoaded.Store(true)

	return nil
}
