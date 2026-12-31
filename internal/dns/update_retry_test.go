package dns

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qdm12/dns/v2/pkg/middlewares/filter/mapfilter"
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/dns/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Loop_loadBlockLists_retriesUntilSuccess(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	logger := NewMockLogger(ctrl)
	logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked")
	filter, err := mapfilter.New(mapfilter.Settings{
		Logger: buildFilterLogger(logger),
	})
	require.NoError(t, err)

	var fail atomic.Bool
	fail.Store(true)
	gomock.InOrder(
		logger.EXPECT().Info("downloading hostnames and IP block lists"),
		logger.EXPECT().Warn(gomock.Any()),
		logger.EXPECT().Info("downloading hostnames and IP block lists"),
		logger.EXPECT().Warn(gomock.Any()),
		logger.EXPECT().Info("downloading hostnames and IP block lists"),
		logger.EXPECT().Debug("filter updated: 1 hostnames, 0 IPs, 0 IP prefixes blocked"),
	)

	client := &http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if fail.Load() {
				return nil, errors.New("i/o timeout")
			}
			body := ""
			if strings.HasSuffix(request.URL.Path, "-hostnames.updated") {
				body = "blocked.example.com\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	timer1 := NewMocktimer(ctrl)
	ticks1 := make(chan time.Time)
	timer1.EXPECT().C().Return(ticks1)
	timer2 := NewMocktimer(ctrl)
	ticks2 := make(chan time.Time)
	timer2.EXPECT().C().Return(ticks2)
	timers := []timer{timer1, timer2}
	delays := make(chan time.Duration, len(timers))

	dnsSettings := settings.DNS{
		ServerEnabled: new(true),
		Blacklist: settings.DNSBlacklist{
			BlockMalicious: new(true),
			BlockAds:       new(false),
		},
	}
	loop := &Loop{
		state:  state.New(nil, dnsSettings, nil),
		filter: filter,
		client: client,
		logger: logger,
		newTimer: func(delay time.Duration) timer {
			delays <- delay
			timer := timers[0]
			timers = timers[1:]
			return timer
		},
	}

	done := make(chan struct{})
	go func() {
		loop.loadBlockLists(t.Context())
		close(done)
	}()

	assert.Equal(t, 10*time.Second, <-delays)
	ticks1 <- time.Time{}
	assert.Equal(t, 20*time.Second, <-delays)
	fail.Store(false)
	ticks2 <- time.Time{}

	<-done
	assert.True(t, loop.listsLoaded.Load())
	assert.Empty(t, timers)
}

func Test_Loop_loadBlockLists_stopsWhenContextCancelled(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	logger := NewMockLogger(ctrl)
	logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked")
	filter, err := mapfilter.New(mapfilter.Settings{
		Logger: buildFilterLogger(logger),
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	logger.EXPECT().Info("downloading hostnames and IP block lists")
	logger.EXPECT().Warn(gomock.Any()).Do(func(string) {
		cancel()
	})

	client := &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("i/o timeout")
		}),
	}

	retryTimer := NewMocktimer(ctrl)
	ticks := make(chan time.Time)
	retryTimer.EXPECT().C().Return(ticks)
	retryTimer.EXPECT().Stop()
	delays := make(chan time.Duration, 1)

	dnsSettings := settings.DNS{
		ServerEnabled: new(true),
		Blacklist: settings.DNSBlacklist{
			BlockMalicious: new(true),
			BlockAds:       new(false),
		},
	}
	loop := &Loop{
		state:  state.New(nil, dnsSettings, nil),
		filter: filter,
		client: client,
		logger: logger,
		newTimer: func(delay time.Duration) timer {
			delays <- delay
			return retryTimer
		},
	}

	loop.loadBlockLists(ctx)

	assert.Equal(t, 10*time.Second, <-delays)
	assert.False(t, loop.listsLoaded.Load())
}

func Test_Loop_OnInternet_loadsBlockListsAsync(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	logger := NewMockLogger(ctrl)
	logger.EXPECT().Debug("filter updated: 0 hostnames, 0 IPs, 0 IP prefixes blocked")
	filter, err := mapfilter.New(mapfilter.Settings{
		Logger: buildFilterLogger(logger),
	})
	require.NoError(t, err)

	gomock.InOrder(
		logger.EXPECT().Info("downloading hostnames and IP block lists"),
		logger.EXPECT().Debug("filter updated: 1 hostnames, 0 IPs, 0 IP prefixes blocked"),
	)

	release := make(chan struct{})
	started := make(chan struct{}, 1)
	client := &http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			body := ""
			if strings.HasSuffix(request.URL.Path, "-hostnames.updated") {
				body = "blocked.example.com\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	dnsSettings := settings.DNS{
		ServerEnabled:  new(true),
		ResolversCheck: new(false),
		Blacklist: settings.DNSBlacklist{
			BlockMalicious: new(true),
			BlockAds:       new(false),
		},
	}
	loop := &Loop{
		state:  state.New(nil, dnsSettings, nil),
		filter: filter,
		client: client,
		logger: logger,
	}

	done := make(chan struct{})
	go func() {
		loop.OnInternet(t.Context())
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("OnInternet blocked on block list download")
	}

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("block list download did not start")
	}

	close(release)
	require.Eventually(t, loop.listsLoaded.Load, time.Second, time.Millisecond)
}
