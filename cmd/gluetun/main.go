package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	_ "github.com/breml/rootcerts"
	"github.com/qdm12/dns/v2/pkg/doh"
	"github.com/qdm12/dns/v2/pkg/nameserver"
	dnsprovider "github.com/qdm12/dns/v2/pkg/provider"
	"github.com/qdm12/gluetun/internal/alpine"
	"github.com/qdm12/gluetun/internal/boringpoll"
	"github.com/qdm12/gluetun/internal/cli"
	"github.com/qdm12/gluetun/internal/command"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/configuration/sources/files"
	"github.com/qdm12/gluetun/internal/configuration/sources/secrets"
	"github.com/qdm12/gluetun/internal/constants"
	copenvpn "github.com/qdm12/gluetun/internal/constants/openvpn"
	cvpn "github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/dns"
	"github.com/qdm12/gluetun/internal/firewall"
	"github.com/qdm12/gluetun/internal/healthcheck"
	"github.com/qdm12/gluetun/internal/httpproxy"
	"github.com/qdm12/gluetun/internal/metrics"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/openvpn"
	"github.com/qdm12/gluetun/internal/openvpn/extract"
	"github.com/qdm12/gluetun/internal/portforward"
	"github.com/qdm12/gluetun/internal/pprof"
	"github.com/qdm12/gluetun/internal/provider"
	"github.com/qdm12/gluetun/internal/publicip"
	"github.com/qdm12/gluetun/internal/restrictednet"
	"github.com/qdm12/gluetun/internal/routing"
	"github.com/qdm12/gluetun/internal/server"
	"github.com/qdm12/gluetun/internal/shadowsocks"
	"github.com/qdm12/gluetun/internal/socks5"
	"github.com/qdm12/gluetun/internal/storage"
	updater "github.com/qdm12/gluetun/internal/updater/loop"
	"github.com/qdm12/gluetun/internal/updater/resolver"
	"github.com/qdm12/gluetun/internal/updater/unzip"
	"github.com/qdm12/gluetun/internal/vpn"
	"github.com/qdm12/goservices"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/qdm12/goshutdown"
	"github.com/qdm12/goshutdown/goroutine"
	"github.com/qdm12/goshutdown/group"
	"github.com/qdm12/goshutdown/order"
	"github.com/qdm12/gosplash"
	"github.com/qdm12/log"
)

//nolint:gochecknoglobals
var (
	version = "unknown"
	commit  = "unknown"
	created = "an unknown date"
)

func main() {
	buildInfo := models.BuildInformation{
		Version: version,
		Commit:  commit,
		Created: created,
	}

	background := context.Background()
	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithCancel(background)

	logger := log.New(log.SetLevel(log.LevelInfo))

	args := os.Args
	netLinkDebugLogger := logger.New(log.SetComponent("netlink"))
	netLinker := netlink.New(netLinkDebugLogger)
	cli := cli.New()
	cmder := command.New()

	reader := reader.New(reader.Settings{
		Sources: []reader.Source{
			secrets.New(logger),
			files.New(logger),
			env.New(env.Settings{}),
		},
		HandleDeprecatedKey: func(source, deprecatedKey, currentKey string) {
			logger.Warn("You are using the old " + source + " " + deprecatedKey +
				", please consider changing it to " + currentKey)
		},
	})

	errorCh := make(chan error)
	go func() {
		errorCh <- _main(ctx, buildInfo, args, logger, reader, netLinker, cmder, cli)
	}()

	// Wait for OS signal or run error
	var err error
	select {
	case receivedSignal := <-signalCh:
		signal.Stop(signalCh)
		fmt.Println("")
		logger.Warn("Caught OS signal " + receivedSignal.String() + ", shutting down")
		cancel()
	case err = <-errorCh:
		close(errorCh)
		if err == nil { // expected exit such as healthcheck
			os.Exit(0)
		}
		logger.Error(err.Error())
		cancel()
	}

	// Shutdown timed sequence, and force exit on second OS signal
	const shutdownGracePeriod = 5 * time.Second
	timer := time.NewTimer(shutdownGracePeriod)
	select {
	case shutdownErr := <-errorCh:
		timer.Stop()
		if shutdownErr != nil {
			logger.Warnf("Shutdown failed: %s", shutdownErr)
			os.Exit(1)
		}

		logger.Info("Shutdown successful")
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case <-timer.C:
		logger.Warn("Shutdown timed out")
		os.Exit(1)
	}
}

//nolint:gocognit,gocyclo,maintidx
func _main(ctx context.Context, buildInfo models.BuildInformation,
	args []string, logger log.LoggerInterface, reader *reader.Reader,
	netLinker netLinker, cmder RunStarter,
	cli clier,
) error {
	if len(args) > 1 { // cli operation
		switch args[1] {
		case "healthcheck":
			return cli.HealthCheck(ctx, reader, logger)
		case "clientkey":
			return cli.ClientKey(args[2:])
		case "openvpnconfig":
			return cli.OpenvpnConfig(ctx, logger, reader, netLinker)
		case "update":
			return cli.Update(ctx, args[2:], logger)
		case "format-servers":
			return cli.FormatServers(args[2:])
		case "genkey":
			return cli.GenKey(args[2:])
		default:
			return fmt.Errorf("command is unknown: %s", args[1])
		}
	}

	announcementExp, err := time.Parse(time.RFC3339, "2026-06-30T00:00:00Z")
	if err != nil {
		return err
	}
	splashSettings := gosplash.Settings{
		User:         "qdm12",
		Repository:   "gluetun",
		Emails:       []string{"quentin.mcgaw@gmail.com"},
		Version:      buildInfo.Version,
		Commit:       buildInfo.Commit,
		Created:      buildInfo.Created,
		Announcement: "Your servers data files are now migrated to /gluetun/servers/",
		AnnounceExp:  announcementExp,
		// Sponsor information
		PaypalUser:    "qmcgaw",
		GithubSponsor: "qdm12",
	}
	for _, line := range gosplash.MakeLines(splashSettings) {
		fmt.Println(line)
	}

	var allSettings settings.Settings
	err = allSettings.Read(reader, logger)
	if err != nil {
		return err
	}
	allSettings.SetDefaults()

	// Note: no need to validate minimal settings for the firewall:
	// - global log level is parsed below
	// - firewall Debug and Enabled are booleans parsed from source
	logLevel, err := log.ParseLevel(allSettings.Log.Level)
	if err != nil {
		return fmt.Errorf("log level: %w", err)
	}
	logger.Patch(log.SetLevel(logLevel))
	netLinker.PatchLoggerLevel(logLevel)

	// Record the DNS resolvers local to this network namespace, before the resolv
	// configuration file is changed below. The internal DNS server uses them to
	// resolve local names, for example the Docker embedded DNS server.
	// Local nameservers configured by the user take precedence over auto-detection.
	var localResolvers []netip.Addr
	if len(allSettings.DNS.LocalNameservers) == 0 {
		localResolvers, err = nameserver.GetPrivateDNSServers(nameserver.SettingsPrivateDNS{
			PublicCIDRsAsLocal:      allSettings.DNS.PublicNameserverCIDRsAsLocal,
			ExcludeOwnIPv4Addresses: true,
			ExcludeOwnIPv6Addresses: true,
		})
		if err != nil {
			logger.Warn("getting private DNS servers: " + err.Error())
		}
	}

	// Make the internal DNS server the system wide one, before the firewall is
	// enabled and before anything slow is done. The container network DNS server
	// forwards queries to the DNS server of the host, which is outside of this
	// network namespace and therefore outside of the VPN tunnel.
	// See https://github.com/qdm12/gluetun/issues/3607
	err = dns.UseDNSSystemWide("/etc/resolv.conf", []netip.Addr(nil))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			logger.Warn("cannot set internal DNS system wide: " + err.Error())
		} else {
			return fmt.Errorf("using internal DNS server system wide: %w", err)
		}
	}

	routingLogger := logger.New(log.SetComponent("routing"))
	routingConf := routing.New(netLinker, routingLogger)

	defaultRoutes, err := routingConf.DefaultRoutes()
	if err != nil {
		return err
	}

	localNetworks, err := routingConf.LocalNetworks()
	if err != nil {
		return err
	}

	iptablesLogLevel, _ := log.ParseLevel(allSettings.Firewall.Iptables.LogLevel)
	iptablesLogger := logger.New(log.SetComponent("iptables"), log.SetLevel(iptablesLogLevel))

	firewallLogger := logger.New(log.SetComponent("firewall"))
	// Gluetun is the only process changing the rules of the network namespace it
	// runs in, so no advisory file lock is needed to wait for the other processes.
	const lockFilePath = ""
	firewallConf, err := firewall.NewConfig(ctx, firewallLogger, iptablesLogger, cmder,
		netLinker, defaultRoutes, localNetworks, lockFilePath)
	if err != nil {
		return err
	}

	if *allSettings.Firewall.Enabled {
		err = firewallConf.SetEnabled(ctx, true)
		if err != nil {
			return err
		}
	}

	// TODO run this in a loop or in openvpn to reload from file without restarting
	storageLogger := logger.New(log.SetComponent("storage"))
	storage, err := storage.New(storageLogger, *allSettings.Storage.ServersEnabled,
		allSettings.Storage.ServersPath, allSettings.Storage.LegacyServersFilepath)
	if err != nil {
		return err
	}

	ipv6SupportLevel, err := netLinker.FindIPv6SupportLevel(ctx,
		allSettings.IPv6.CheckAddresses, firewallConf)
	if err != nil {
		return fmt.Errorf("checking for IPv6 support: %w", err)
	}
	ipv6Supported := ipv6SupportLevel == netlink.IPv6Supported ||
		ipv6SupportLevel == netlink.IPv6Internet

	err = allSettings.Validate(storage, ipv6Supported, logger)
	if err != nil {
		return err
	}

	allSettings.Pprof.HTTPServer.Logger = logger.New(log.SetComponent("pprof"))
	pprofServer, err := pprof.New(allSettings.Pprof)
	if err != nil {
		return fmt.Errorf("creating Pprof server: %w", err)
	}

	puid, pgid := int(*allSettings.System.PUID), int(*allSettings.System.PGID)

	const clientTimeout = 35 * time.Second
	httpClient := &http.Client{Timeout: clientTimeout}
	// Create configurators
	alpineConf := alpine.New()
	openvpnPUID, openvpnPGID := puid, pgid
	if allSettings.VPN.Type == cvpn.OpenVPN {
		const defaultUsername = "nonrootuser"
		processUser, err := alpineConf.CreateUser(defaultUsername, puid, pgid)
		switch {
		case errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS):
			logger.Warn("creating user: " + err.Error() + "; running OpenVPN as root")
			processUser = "root"
			openvpnPUID, openvpnPGID = 0, 0
		case err != nil:
			return fmt.Errorf("creating user: %w", err)
		case processUser != defaultUsername:
			logger.Info("using existing username " + processUser + " corresponding to user id " + fmt.Sprint(puid))
		}
		allSettings.VPN.OpenVPN.ProcessUser = processUser
	}

	ovpnConf := openvpn.New(
		logger.New(log.SetComponent("openvpn configurator")),
		cmder, openvpnPUID, openvpnPGID,
	)
	ovpnVersion := ovpnConf.Version27
	if allSettings.VPN.OpenVPN.Version == copenvpn.Openvpn25 {
		ovpnVersion = ovpnConf.Version25
	}

	err = printVersions(ctx, logger, []printVersionElement{
		{name: "Alpine", getVersion: alpineConf.Version},
		{name: "OpenVPN", getVersion: ovpnVersion},
		{name: "Firewall", getVersion: firewallConf.Version},
	})
	if err != nil {
		return err
	}

	logger.Info(allSettings.String())

	for _, warning := range allSettings.Warnings() {
		logger.Warn(warning)
	}

	err = createDirectories()
	if err != nil {
		return fmt.Errorf("creating directories: %w", err)
	}

	if err := routingConf.Setup(); err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			logger.Warn("💡 Tip: Are you passing NET_ADMIN capability to gluetun?")
		}
		return fmt.Errorf("setting up routing: %w", err)
	}
	defer func() {
		routingLogger.Info("routing cleanup...")
		if err := routingConf.TearDown(); err != nil {
			routingLogger.Error("cannot teardown routing: " + err.Error())
		}
	}()

	if err := firewallConf.SetOutboundSubnets(ctx, allSettings.Firewall.OutboundSubnets); err != nil {
		return err
	}
	if err := routingConf.SetOutboundRoutes(allSettings.Firewall.OutboundSubnets); err != nil {
		return err
	}

	err = routingConf.AddLocalRules(localNetworks)
	if err != nil {
		return fmt.Errorf("adding local rules: %w", err)
	}

	for _, port := range allSettings.Firewall.InputPorts {
		for _, defaultRoute := range defaultRoutes {
			err = firewallConf.SetAllowedPort(ctx, port, defaultRoute.NetInterface)
			if err != nil {
				return err
			}
		}
	} // TODO move inside firewall?

	// Shutdown settings
	const totalShutdownTimeout = 4 * time.Second
	const defaultShutdownTimeout = 400 * time.Millisecond
	defaultShutdownOnSuccess := func(goRoutineName string) {
		logger.Info(goRoutineName + ": terminated ✔️")
	}
	defaultShutdownOnFailure := func(goRoutineName string, err error) {
		logger.Warn(goRoutineName + ": " + err.Error() + " ⚠️")
	}
	defaultGroupOptions := []group.Option{
		group.OptionTimeout(defaultShutdownTimeout),
		group.OptionOnSuccess(defaultShutdownOnSuccess),
	}

	controlGroupHandler := goshutdown.NewGroupHandler("control", defaultGroupOptions...)
	tickersGroupHandler := goshutdown.NewGroupHandler("tickers", defaultGroupOptions...)
	otherGroupHandler := goshutdown.NewGroupHandler("other", defaultGroupOptions...)

	if *allSettings.Pprof.Enabled {
		// TODO run in run loop so this can be patched at runtime
		pprofReady := make(chan struct{})
		pprofHandler, pprofCtx, pprofDone := goshutdown.NewGoRoutineHandler("pprof server")
		go pprofServer.Run(pprofCtx, pprofReady, pprofDone)
		otherGroupHandler.Add(pprofHandler)
		<-pprofReady
	}

	publicIPLooper, err := publicip.NewLoop(allSettings.PublicIP, puid, pgid, httpClient,
		logger.New(log.SetComponent("ip getter")))
	if err != nil {
		return fmt.Errorf("creating public ip loop: %w", err)
	}
	publicIPRunError, err := publicIPLooper.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting public ip loop: %w", err)
	}

	portForwardLogger := logger.New(log.SetComponent("port forwarding"))
	portForwardLooper := portforward.NewLoop(allSettings.VPN.Provider.PortForwarding,
		routingConf, httpClient, firewallConf, publicIPLooper, portForwardLogger, cmder, puid, pgid)
	portForwardRunError, err := portForwardLooper.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting port forwarding loop: %w", err)
	}

	dnsLogger := logger.New(log.SetComponent("dns"))
	dnsLooper, err := dns.NewLoop(allSettings.DNS, httpClient,
		dnsLogger, localNetworksToPrefixes(localNetworks), localResolvers, firewallConf)
	if err != nil {
		return fmt.Errorf("creating DNS loop: %w", err)
	}

	dnsHandler, dnsCtx, dnsDone := goshutdown.NewGoRoutineHandler(
		"dns", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	go dnsLooper.Run(dnsCtx, dnsDone)
	otherGroupHandler.Add(dnsHandler)
	// Start the DNS server right away, before the VPN tunnel is up, so that it
	// answers queries from the moment the resolv configuration file points to it.
	// The block lists are loaded later, once the VPN tunnel is up.
	// The firewall prevents any leak in any case, so it is not an issue for the
	// DNS server to be started here.
	_, _ = dnsLooper.ApplyStatus(ctx, constants.Running)

	dnsTickerHandler, dnsTickerCtx, dnsTickerDone := goshutdown.NewGoRoutineHandler(
		"dns ticker", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	go dnsLooper.RunRestartTicker(dnsTickerCtx, dnsTickerDone)
	controlGroupHandler.Add(dnsTickerHandler)

	socks5Loop := socks5.NewLoop(socks5.Settings{
		Enabled:      *allSettings.Socks5.Enabled,
		Username:     *allSettings.Socks5.Username,
		Password:     *allSettings.Socks5.Password,
		Address:      allSettings.Socks5.ListeningAddress,
		AllowedCIDRs: stringsToIPPrefixes(allSettings.Socks5.AllowedCIDRs),
		Logger:       logger.New(log.SetComponent("socks5")),
	})
	socks5RunError, err := socks5Loop.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting SOCKS5 server loop: %w", err)
	}

	healthLogger := logger.New(log.SetComponent("healthcheck"))
	healthcheckServer := healthcheck.NewServer(allSettings.Health, healthLogger)
	healthServerHandler, healthServerCtx, healthServerDone := goshutdown.NewGoRoutineHandler(
		"HTTP health server", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	go healthcheckServer.Run(healthServerCtx, healthServerDone)
	healthChecker := healthcheck.NewChecker(healthLogger)

	// Note: we use a separate DoH dialer for the VPN servers data updater, separate from the
	// main DNS local server to make sure no request is blocked by filters.
	dohDialer, err := doh.New(doh.Settings{
		UpstreamResolvers: []dnsprovider.Provider{dnsprovider.Cloudflare(), dnsprovider.Google()},
	})
	if err != nil {
		return fmt.Errorf("creating updater DoH dialer: %w", err)
	}
	updaterLogger := logger.New(log.SetComponent("updater"))

	// Used by providers making a single API request when the VPN is not
	// connected yet, to get dynamic information such as the default ports.
	// The client is only used by a provider when the user allows API access
	// without the VPN tunnel, which is off by default.
	// Note IPv6 is only used when the host has an IPv6 internet access, because
	// the requests go through the host network and not through the tunnel.
	restrictedNetClient := restrictednet.New(restrictednet.Settings{
		DefaultInterface: defaultRoutes[0].NetInterface,
		IPv6Supported:    new(ipv6SupportLevel == netlink.IPv6Internet),
		Firewall:         firewallConf,
		UpstreamResolvers: []dnsprovider.Provider{
			dnsprovider.Cloudflare(), dnsprovider.Google(),
		},
	})

	unzipper := unzip.New(httpClient)
	parallelResolver := resolver.NewParallelResolver(dohDialer)
	openvpnFileExtractor := extract.New()
	providers := provider.NewProviders(storage, time.Now, updaterLogger,
		httpClient, unzipper, parallelResolver, openvpnFileExtractor, allSettings.Updater,
		restrictedNetClient, *allSettings.VPN.Provider.AllowAPIWithoutVPN)

	boringPollLogger := logger.New(log.SetComponent("boring poll"))
	boringPoll := boringpoll.New(httpClient, boringPollLogger, allSettings.BoringPoll)

	vpnLogger := logger.New(log.SetComponent("vpn"))
	vpnLooper := vpn.NewLoop(allSettings.VPN, ipv6SupportLevel,
		allSettings.IPv6.CheckAddresses, allSettings.Firewall.VPNInputPorts,
		providers, storage, boringPoll, allSettings.Health, healthChecker, healthcheckServer,
		ovpnConf, netLinker, firewallConf, routingConf, portForwardLooper, cmder, publicIPLooper,
		dnsLooper, vpnLogger, httpClient, buildInfo, *allSettings.Version.Enabled)
	const vpnShutdownTimeout = 4 * time.Second // OpenVPN can take up to 3 seconds to exit
	vpnHandler, vpnCtx, vpnDone := goshutdown.NewGoRoutineHandler(
		"vpn", goroutine.OptionTimeout(vpnShutdownTimeout),
	)
	go vpnLooper.Run(vpnCtx, vpnDone)

	metricsServer, err := metrics.New(allSettings.Metrics, logger, vpnLooper, netLinker)
	if err != nil {
		return fmt.Errorf("creating metrics server: %w", err)
	}
	metricsRunError, err := metricsServer.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting metrics server: %w", err)
	}

	updaterLooper := updater.NewLoop(allSettings.Updater,
		providers, storage, httpClient, updaterLogger)
	updaterHandler, updaterCtx, updaterDone := goshutdown.NewGoRoutineHandler(
		"updater", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	// wait for updaterLooper.Restart() or its ticket launched with RunRestartTicker
	go updaterLooper.Run(updaterCtx, updaterDone)
	tickersGroupHandler.Add(updaterHandler)

	updaterTickerHandler, updaterTickerCtx, updaterTickerDone := goshutdown.NewGoRoutineHandler(
		"updater ticker", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	go updaterLooper.RunRestartTicker(updaterTickerCtx, updaterTickerDone)
	controlGroupHandler.Add(updaterTickerHandler)

	httpProxyLooper := httpproxy.NewLoop(
		logger.New(log.SetComponent("http proxy")),
		allSettings.HTTPProxy,
	)
	httpProxyHandler, httpProxyCtx, httpProxyDone := goshutdown.NewGoRoutineHandler(
		"http proxy", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	go httpProxyLooper.Run(httpProxyCtx, httpProxyDone)
	otherGroupHandler.Add(httpProxyHandler)
	if *allSettings.HTTPProxy.Enabled {
		_, err = httpProxyLooper.ApplyStatus(ctx, constants.Running)
		if err != nil {
			logger.Warnf("starting http proxy: %s", err)
		}
	}

	shadowsocksLooper := shadowsocks.NewLoop(allSettings.Shadowsocks,
		logger.New(log.SetComponent("shadowsocks")))
	shadowsocksHandler, shadowsocksCtx, shadowsocksDone := goshutdown.NewGoRoutineHandler(
		"shadowsocks proxy", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	go shadowsocksLooper.Run(shadowsocksCtx, shadowsocksDone)
	otherGroupHandler.Add(shadowsocksHandler)

	httpServerHandler, httpServerCtx, httpServerDone := goshutdown.NewGoRoutineHandler(
		"http server", goroutine.OptionTimeout(defaultShutdownTimeout),
	)
	httpServer, err := server.New(httpServerCtx, allSettings.ControlServer,
		logger.New(log.SetComponent("http server")),
		buildInfo, vpnLooper, portForwardLooper, dnsLooper, updaterLooper, publicIPLooper,
		storage, ipv6SupportLevel.IsSupported())
	if err != nil {
		return fmt.Errorf("setting up control server: %w", err)
	}
	httpServerReady := make(chan struct{})
	go httpServer.Run(httpServerCtx, httpServerReady, httpServerDone)
	<-httpServerReady
	controlGroupHandler.Add(httpServerHandler)

	orderHandler := goshutdown.NewOrderHandler("gluetun",
		order.OptionTimeout(totalShutdownTimeout),
		order.OptionOnSuccess(defaultShutdownOnSuccess),
		order.OptionOnFailure(defaultShutdownOnFailure))
	orderHandler.Append(controlGroupHandler, tickersGroupHandler, healthServerHandler,
		vpnHandler, otherGroupHandler)

	// Start VPN for the first time in a blocking call
	// until the VPN is launched
	_, err = vpnLooper.ApplyStatus(ctx, constants.Running) // TODO option to disable with variable
	if err != nil {
		// Only possible with a done context: the loop returned without taking
		// the start signal, which means the program is shutting down. Keep on
		// going so the shutdown sequence runs and exits with code 0.
		logger.Warnf("starting vpn: %s", err)
	}

	stoppers := []goservices.Stopper{
		portForwardLooper, publicIPLooper, socks5Loop, metricsServer,
	}
	return waitAndShutdown(ctx, portForwardRunError, publicIPRunError,
		socks5RunError, metricsRunError, stoppers, orderHandler.Shutdown, logger)
}

func waitAndShutdown(ctx context.Context,
	portForwardRunError, publicIPRunError, socks5RunError, metricsRunError <-chan error,
	stoppers []goservices.Stopper, shutdown func(context.Context) error,
	logger log.LoggerInterface,
) error {
	var runErr error
	select {
	case <-ctx.Done():
	case err := <-portForwardRunError:
		runErr = fmt.Errorf("port forwarding loop crashed: %w", err)
	case err := <-publicIPRunError:
		runErr = fmt.Errorf("public IP loop crashed: %w", err)
	case err := <-socks5RunError:
		runErr = fmt.Errorf("SOCKS5 server loop crashed: %w", err)
	case err := <-metricsRunError:
		runErr = fmt.Errorf("metrics server crashed: %w", err)
	}

	for _, stopper := range stoppers {
		err := stopper.Stop()
		if err != nil {
			logger.Error("stopping " + stopper.String() + ": " + err.Error())
		}
	}

	shutdownErr := shutdown(context.Background())
	if runErr != nil {
		if shutdownErr != nil {
			logger.Warn("shutting down: " + shutdownErr.Error())
		}
		return runErr
	}
	return shutdownErr
}

type printVersionElement struct {
	name       string
	getVersion func(ctx context.Context) (version string, err error)
}

type infoer interface {
	Info(s string)
}

func createDirectories() error {
	// create /tmp/gluetun if it does not exist with correct
	// permissions for sharing with nonrootuser
	_, err := os.Stat("/tmp/gluetun")
	switch {
	case errors.Is(err, os.ErrNotExist):
		// TODO v4: remove world permission (0770 or 2770)
		// TODO v4: chown root:PGID for sharing with nonrootuser
		const tmpPermission = fs.FileMode(0o775)
		err = os.MkdirAll("/tmp/gluetun", tmpPermission)
		if err != nil {
			return fmt.Errorf("creating /tmp/gluetun: %w", err)
		}
		// chmod explicitly since MkdirAll is subject to the umask
		err = os.Chmod("/tmp/gluetun", tmpPermission)
		if err != nil {
			return fmt.Errorf("setting /tmp/gluetun permissions: %w", err)
		}
	case err != nil:
		return fmt.Errorf("checking /tmp/gluetun: %w", err)
	}

	// /gluetun is not shared with nonrootuser
	const gluetunPermission = fs.FileMode(0o755)
	err = os.MkdirAll("/gluetun", gluetunPermission)
	if err != nil {
		return fmt.Errorf("creating /gluetun: %w", err)
	}

	return nil
}

func printVersions(ctx context.Context, logger infoer,
	elements []printVersionElement,
) (err error) {
	const timeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for _, element := range elements {
		version, err := element.getVersion(ctx)
		if err != nil {
			return fmt.Errorf("getting %s version: %w", element.name, err)
		}
		logger.Info(element.name + " version: " + version)
	}

	return nil
}

func localNetworksToPrefixes(localNetworks []routing.LocalNetwork) (prefixes []netip.Prefix) {
	prefixes = make([]netip.Prefix, len(localNetworks))
	for i, localNetwork := range localNetworks {
		prefixes[i] = localNetwork.IPNet
	}
	return prefixes
}

func stringsToIPPrefixes(strings []string) (prefixes []netip.Prefix) {
	prefixes = make([]netip.Prefix, len(strings))
	for i, s := range strings {
		prefixes[i] = netip.MustParsePrefix(s)
	}
	return prefixes
}

type netLinker interface {
	Addresser
	Router
	Ruler
	Linker
	IsWireguardSupported() (ok bool, err error)
	FindIPv6SupportLevel(ctx context.Context,
		checkAddresses []netip.AddrPort, firewall netlink.Firewall,
	) (level netlink.IPv6SupportLevel, err error)
	FlushConntrack() error
	PatchLoggerLevel(level log.Level)
}

type Addresser interface {
	AddrList(linkIndex uint32, family uint8) (
		addresses []netip.Prefix, err error)
	AddrReplace(linkIndex uint32, addr netip.Prefix) error
}

type Router interface {
	RouteList(family uint8) (routes []netlink.Route, err error)
	RouteAdd(route netlink.Route) error
	RouteDel(route netlink.Route) error
	RouteReplace(route netlink.Route) error
}

type Ruler interface {
	RuleList(family uint8) (rules []netlink.Rule, err error)
	RuleAdd(rule netlink.Rule) error
	RuleDel(rule netlink.Rule) error
}

type Linker interface {
	LinkList() (links []netlink.Link, err error)
	LinkByName(name string) (link netlink.Link, err error)
	LinkByIndex(index uint32) (link netlink.Link, err error)
	LinkAdd(link netlink.Link) (linkIndex uint32, err error)
	LinkDel(linkIndex uint32) (err error)
	LinkSetUp(linkIndex uint32) (err error)
	LinkSetDown(linkIndex uint32) (err error)
	LinkSetMTU(linkIndex, mtu uint32) error
}

type clier interface {
	ClientKey(args []string) error
	FormatServers(args []string) error
	OpenvpnConfig(ctx context.Context, logger cli.OpenvpnConfigLogger, reader *reader.Reader,
		ipv6Checker cli.IPv6Checker) error
	HealthCheck(ctx context.Context, reader *reader.Reader, warner cli.Warner) error
	Update(ctx context.Context, args []string, logger cli.UpdaterLogger) error
	GenKey(args []string) error
}

type RunStarter interface {
	Run(cmd *exec.Cmd) (output string, err error)
	Start(cmd *exec.Cmd) (stdoutLines, stderrLines <-chan string,
		waitError <-chan error, err error)
	RunAndLog(ctx context.Context, commandString string,
		logger command.Logger) (err error)
}
