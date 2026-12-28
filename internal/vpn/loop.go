package vpn

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/backoff"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/loopstate"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/vpn/state"
	"github.com/qdm12/log"
)

type Loop struct {
	statusManager  *loopstate.State
	state          *state.State
	providers      Providers
	storage        Storage
	healthSettings settings.Health
	healthChecker  HealthChecker
	healthServer   HealthServer
	// Fixed parameters
	buildInfo          models.BuildInformation
	versionInfo        bool
	ipv6SupportLevel   netlink.IPv6SupportLevel
	ipv6CheckAddresses []netip.AddrPort
	vpnInputPorts      []uint16 // TODO make changeable through stateful firewall
	// Configurators
	openvpnConf OpenVPN
	netLinker   NetLinker
	fw          Firewall
	routing     Routing
	portForward PortForward
	publicip    PublicIPLoop
	dnsLooper   DNSLoop
	boringPoll  Service
	// Other objects
	cmder  Cmder // for OpenVPN and up/down commands
	logger log.LoggerInterface
	client *http.Client
	dialer dialer
	// Internal channels and values
	stop         <-chan struct{}
	stopped      chan<- struct{}
	start        <-chan struct{}
	running      chan<- models.LoopStatus
	userTrigger  bool
	healthDoneMu sync.Mutex
	healthDone   <-chan struct{}
	// Backoff and pending healthcheck restart state
	backoffMu     sync.Mutex
	backoff       *backoff.State
	restartMu     sync.Mutex
	restartSeq    uint64
	restartCancel context.CancelFunc
	newTimer      func(duration time.Duration) (timerC <-chan time.Time, stop func() bool)
}

func NewLoop(vpnSettings settings.VPN, ipv6SupportLevel netlink.IPv6SupportLevel,
	ipv6CheckAddresses []netip.AddrPort, vpnInputPorts []uint16,
	providers Providers, storage Storage, boringPoll Service,
	healthSettings settings.Health, healthChecker HealthChecker, healthServer HealthServer,
	openvpnConf OpenVPN, netLinker NetLinker, fw Firewall, routing Routing,
	portForward PortForward, cmder Cmder,
	publicip PublicIPLoop, dnsLooper DNSLoop,
	logger log.LoggerInterface, client *http.Client,
	buildInfo models.BuildInformation, versionInfo bool,
) *Loop {
	start := make(chan struct{})
	running := make(chan models.LoopStatus)
	stop := make(chan struct{})
	stopped := make(chan struct{})

	statusManager := loopstate.New(constants.Stopped, start, running, stop, stopped)

	// Initialize healthDone channel to a closed channel so that the first time
	// we call <-l.healthDone it does not block
	healthDone := make(chan struct{})
	close(healthDone)

	const defaultInitialBackoff = 15 * time.Second
	initialBackoff := defaultInitialBackoff
	if healthSettings.RestartDelayInitial != nil {
		initialBackoff = *healthSettings.RestartDelayInitial
	}
	const defaultMaxBackoff = 5 * time.Minute
	maxBackoff := defaultMaxBackoff
	if healthSettings.RestartDelayMax != nil {
		maxBackoff = *healthSettings.RestartDelayMax
	}
	const neverGiveUp = 0

	loop := &Loop{
		statusManager:      statusManager,
		providers:          providers,
		storage:            storage,
		healthSettings:     healthSettings,
		healthChecker:      healthChecker,
		healthServer:       healthServer,
		buildInfo:          buildInfo,
		versionInfo:        versionInfo,
		ipv6SupportLevel:   ipv6SupportLevel,
		ipv6CheckAddresses: ipv6CheckAddresses,
		vpnInputPorts:      vpnInputPorts,
		boringPoll:         boringPoll,
		openvpnConf:        openvpnConf,
		netLinker:          netLinker,
		fw:                 fw,
		routing:            routing,
		portForward:        portForward,
		publicip:           publicip,
		dnsLooper:          dnsLooper,
		cmder:              cmder,
		logger:             logger,
		client:             client,
		dialer:             new(net.Dialer),
		start:              start,
		running:            running,
		stop:               stop,
		stopped:            stopped,
		userTrigger:        true,
		healthDone:         healthDone,
		backoff:            backoff.New(initialBackoff, maxBackoff, neverGiveUp),
		newTimer: func(duration time.Duration) (<-chan time.Time, func() bool) {
			timer := time.NewTimer(duration)
			return timer.C, timer.Stop
		},
	}
	loop.state = state.New(loop, vpnSettings)
	return loop
}

func (l *Loop) resetBackoff() {
	l.backoffMu.Lock()
	defer l.backoffMu.Unlock()
	l.backoff.Reset()
}

func (l *Loop) getAndAdvanceBackoff() time.Duration {
	l.backoffMu.Lock()
	defer l.backoffMu.Unlock()
	return l.backoff.Failure().Delay
}

func (l *Loop) claimHealthDone(ctx context.Context) (nextDone chan struct{}, ok bool) {
	for {
		l.healthDoneMu.Lock()
		prevDone := l.healthDone
		l.healthDoneMu.Unlock()

		select {
		case <-prevDone:
		case <-ctx.Done():
			return nil, false
		}
		if ctx.Err() != nil {
			return nil, false
		}

		nextDone = make(chan struct{})
		l.healthDoneMu.Lock()
		claimed := l.healthDone == prevDone
		if claimed {
			l.healthDone = nextDone
		}
		l.healthDoneMu.Unlock()
		if claimed {
			return nextDone, true
		}
	}
}

func (l *Loop) getRestartSeq() uint64 {
	l.restartMu.Lock()
	defer l.restartMu.Unlock()
	return l.restartSeq
}

func (l *Loop) startRestartWait(ctx context.Context, expectedSeq uint64) (
	waitCtx context.Context, cancel context.CancelFunc, ok bool,
) {
	l.restartMu.Lock()
	defer l.restartMu.Unlock()
	if l.restartSeq != expectedSeq {
		return nil, nil, false
	}
	if l.restartCancel != nil {
		l.restartCancel()
	}
	waitCtx, cancel = context.WithCancel(ctx)
	l.restartCancel = cancel
	return waitCtx, cancel, true
}

func (l *Loop) cancelPendingRestart() {
	l.restartMu.Lock()
	defer l.restartMu.Unlock()
	l.restartSeq++
	if l.restartCancel != nil {
		l.restartCancel()
		l.restartCancel = nil
	}
}
