package httpproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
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
		listeningAddressCh := expectListeningAddress(t, logger)

		runCtx, runCancel := context.WithCancel(ctx)
		server := New(runCtx, "127.0.0.1:0", logger, false, false, "", "", time.Second, 0)

		errorCh := make(chan error)
		go server.Run(runCtx, errorCh)
		t.Cleanup(func() {
			runCancel()
			runErr := <-errorCh
			assert.NoError(t, runErr)
		})
		proxyAddress := receiveListeningAddress(t, listeningAddressCh)

		proxyURL, err := url.Parse("http://" + proxyAddress)
		require.NoError(t, err)

		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
		t.Cleanup(transport.CloseIdleConnections)

		const clientTimeout = 5 * time.Second
		httpClient := &http.Client{
			Transport: transport,
			Timeout:   clientTimeout,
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
		listeningAddressCh := expectListeningAddress(t, logger)

		const shortReadHeaderTimeout = 50 * time.Millisecond
		runCtx, runCancel := context.WithCancel(ctx)
		server := New(runCtx, "127.0.0.1:0", logger, false, false, "", "", shortReadHeaderTimeout, 0)

		errorCh := make(chan error)
		go server.Run(runCtx, errorCh)
		t.Cleanup(func() {
			runCancel()
			runErr := <-errorCh
			assert.NoError(t, runErr)
		})
		proxyAddress := receiveListeningAddress(t, listeningAddressCh)

		dialer := net.Dialer{}
		connection, err := dialer.DialContext(ctx, "tcp", proxyAddress)
		require.NoError(t, err)
		t.Cleanup(func() { _ = connection.Close() })

		deadline, hasDeadline := t.Deadline()
		if hasDeadline {
			require.NoError(t, connection.SetDeadline(deadline))
		}

		// Send incomplete HTTP headers without terminating CRLF so the server hits ReadHeaderTimeout.
		_, err = connection.Write([]byte("POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"))
		require.NoError(t, err)

		_, err = connection.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}

// expectListeningAddress makes the logger mock capture the listening address the server
// logs, which is only determined once its listener is bound to the zero port. It returns
// a channel receiving that address.
func expectListeningAddress(t *testing.T, logger *MockLogger) <-chan string {
	t.Helper()

	listeningAddressCh := make(chan string, 1)
	logger.EXPECT().Info(gomock.Any()).Do(func(message string) {
		const listeningOnPrefix = "listening on "
		assert.True(t, strings.HasPrefix(message, listeningOnPrefix), "unexpected message %q", message)
		listeningAddressCh <- strings.TrimPrefix(message, listeningOnPrefix)
	})
	return listeningAddressCh
}

// receiveListeningAddress waits for the address captured by expectListeningAddress. The
// listener is bound before the server logs it, so no dial retry is needed to use it.
func receiveListeningAddress(t *testing.T, listeningAddressCh <-chan string) string {
	t.Helper()

	ctx := t.Context()
	select {
	case address := <-listeningAddressCh:
		return address
	case <-ctx.Done():
		require.NoError(t, ctx.Err())
		return ""
	}
}
