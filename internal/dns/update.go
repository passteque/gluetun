package dns

import (
	"context"
	"fmt"

	"github.com/qdm12/dns/v2/pkg/blockbuilder"
	"github.com/qdm12/dns/v2/pkg/middlewares/filter/update"
	"github.com/qdm12/gluetun/internal/configuration/settings"
)

// OnTunnelUp drops the connections to the upstream resolvers made through the
// previous VPN tunnel. It is called when the tunnel is up so the DNS server
// does not keep using connections that went through the previous tunnel.
func (l *Loop) OnTunnelUp() {
	dialer := l.dialer.Load()
	if dialer != nil {
		err := dialer.renew()
		if err != nil {
			l.logger.Warn("renewing connections to upstream resolvers: " + err.Error())
		}
	}
}

// OnInternet downloads the block lists the first time it is called, and logs
// the DNS resolvers detected through the network. Both need the network to be
// reachable, which is why the caller calls it once internet connectivity is
// confirmed. The status of the DNS server is not looked at: the block lists
// are kept in the filter, which is shared with the server, so they are used as
// soon as the server runs. Once loaded, the block lists are refreshed by
// RunRestartTicker every update period, and are left untouched when the update
// period is 0.
func (l *Loop) OnInternet(ctx context.Context) {
	settings := l.GetSettings()
	if *settings.ServerEnabled && !l.listsLoaded.Load() {
		err := l.updateFiles(ctx, settings)
		if err != nil {
			l.logger.Warn("downloading block lists failed, skipping: " + err.Error())
		}
	}

	l.checkResolvers(ctx, *settings.ResolversCheck)
}

func (l *Loop) updateFiles(ctx context.Context, settings settings.DNS) (err error) {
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
