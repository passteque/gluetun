package httpproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Server_Run(t *testing.T) {
	t.Parallel()

	t.Run("plain_http_get_and_post", func(t *testing.T) {
		t.Parallel()

		ctx := t.Context()

		upstream := httptest.NewServer(http.HandlerFunc(func(
			responseWriter http.ResponseWriter, request *http.Request,
		) {
			switch request.Method {
			case http.MethodGet:
				responseWriter.WriteHeader(http.StatusOK)
				_, _ = responseWriter.Write([]byte("hello-get-response"))
			case http.MethodPost:
				body, err := io.ReadAll(request.Body)
				if err != nil {
					http.Error(responseWriter, err.Error(), http.StatusInternalServerError)
					return
				}
				responseWriter.WriteHeader(http.StatusCreated)
				_, _ = responseWriter.Write(body)
			default:
				http.Error(responseWriter, "unexpected method", http.StatusMethodNotAllowed)
			}
		}))
		t.Cleanup(upstream.Close)

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		logger.EXPECT().Info(regexMatcher{listeningPattern})

		runCtx, runCancel := context.WithCancel(ctx)
		const (
			address           = "127.0.0.1:0"
			stealth           = false
			verbose           = false
			username          = ""
			password          = ""
			readHeaderTimeout = time.Second
			readTimeout       = 0
		)
		server := New(runCtx, address, logger, stealth, verbose,
			username, password, readHeaderTimeout, readTimeout)

		errorCh := make(chan error)
		go server.Run(runCtx, errorCh)
		t.Cleanup(func() {
			runCancel()
			runErr := <-errorCh
			assert.NoError(t, runErr)
		})
		proxyAddress := server.GetAddress()
		require.NotEmpty(t, proxyAddress)

		proxyURL, err := url.Parse("http://" + proxyAddress)
		require.NoError(t, err)

		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
		t.Cleanup(transport.CloseIdleConnections)

		httpClient := &http.Client{
			Transport: transport,
		}

		getRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+"/get", nil)
		require.NoError(t, err)
		getResponse, err := httpClient.Do(getRequest)
		require.NoError(t, err)
		getBody, err := io.ReadAll(getResponse.Body)
		require.NoError(t, getResponse.Body.Close())
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, getResponse.StatusCode)
		assert.Equal(t, "hello-get-response", string(getBody))

		postPayload := []byte("plain-http-post-body")
		postRequest, err := http.NewRequestWithContext(
			ctx, http.MethodPost, upstream.URL+"/post", bytes.NewReader(postPayload),
		)
		require.NoError(t, err)
		postResponse, err := httpClient.Do(postRequest)
		require.NoError(t, err)
		postBody, err := io.ReadAll(postResponse.Body)
		require.NoError(t, postResponse.Body.Close())
		require.NoError(t, err)
		assert.Equal(t, http.StatusCreated, postResponse.StatusCode)
		assert.Equal(t, postPayload, postBody)
	})

	t.Run("read_header_timeout_enforced", func(t *testing.T) {
		t.Parallel()

		ctx := t.Context()

		ctrl := gomock.NewController(t)
		logger := NewMockLogger(ctrl)
		logger.EXPECT().Info(regexMatcher{listeningPattern})

		runCtx, runCancel := context.WithCancel(ctx)
		const (
			address           = "127.0.0.1:0"
			stealth           = false
			verbose           = false
			username          = ""
			password          = ""
			readHeaderTimeout = time.Nanosecond
			readTimeout       = 0
		)
		server := New(runCtx, address, logger, stealth, verbose,
			username, password, readHeaderTimeout, readTimeout)

		errorCh := make(chan error)
		go server.Run(runCtx, errorCh)
		t.Cleanup(func() {
			runCancel()
			runErr := <-errorCh
			assert.NoError(t, runErr)
		})
		proxyAddress := server.GetAddress()
		require.NotEmpty(t, proxyAddress)

		dialer := net.Dialer{}
		connection, err := dialer.DialContext(ctx, "tcp", proxyAddress)
		require.NoError(t, err)
		t.Cleanup(func() { _ = connection.Close() })

		// Send no headers so the server hits ReadHeaderTimeout and closes the connection.
		_, err = connection.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}

var listeningPattern = regexp.MustCompile(`^listening on 127\.0\.0\.1:[1-9][0-9]{0,4}$`)

type regexMatcher struct {
	pattern *regexp.Regexp
}

func (m regexMatcher) Matches(x any) bool {
	message, ok := x.(string)
	return ok && m.pattern.MatchString(message)
}

func (m regexMatcher) String() string {
	return "matches pattern " + m.pattern.String()
}
