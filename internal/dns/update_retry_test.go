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
		logger.EXPECT().Warn(gomock.Any()).Do(func(string) {
			fail.Store(false)
		}),
		logger.EXPECT().Info("downloading hostnames and IP block lists"),
		logger.EXPECT().Debug("filter updated: 1 hostnames, 0 IPs, 0 IP prefixes blocked"),
	)

	var requestCount atomic.Int32
	client := &http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			requestCount.Add(1)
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

	dnsSettings := settings.DNS{
		ServerEnabled: new(true),
		Blacklist: settings.DNSBlacklist{
			BlockMalicious: new(true),
			BlockAds:       new(false),
		},
	}
	loop := &Loop{
		state:          state.New(nil, dnsSettings, nil),
		filter:         filter,
		client:         client,
		logger:         logger,
		updateRetry:    time.Millisecond,
		updateRetryMax: 2 * time.Millisecond,
	}

	loop.loadBlockLists(t.Context())

	assert.True(t, loop.listsLoaded.Load())
	assert.GreaterOrEqual(t, requestCount.Load(), int32(3))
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

	dnsSettings := settings.DNS{
		ServerEnabled: new(true),
		Blacklist: settings.DNSBlacklist{
			BlockMalicious: new(true),
			BlockAds:       new(false),
		},
	}
	loop := &Loop{
		state:          state.New(nil, dnsSettings, nil),
		filter:         filter,
		client:         client,
		logger:         logger,
		updateRetry:    time.Hour,
		updateRetryMax: time.Hour,
	}

	loop.loadBlockLists(ctx)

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
