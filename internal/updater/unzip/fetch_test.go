package unzip

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Unzipper_FetchAndExtract(t *testing.T) {
	t.Parallel()

	const ovpnContent = "client\nremote example.com 1194 udp\n"
	zipBytes := testZip(t, map[string]string{
		"dir/server.ovpn": ovpnContent,
		"dir/notes.txt":   "ignored, not an OpenVPN file",
	})

	testCases := map[string]struct {
		ctxModifiers       func(ctx context.Context) context.Context
		serverStatusCode   int
		expectedUserAgent  string
		expectedSecFetch   string
		expectedContents   map[string][]byte
		expectedErrMessage string
	}{
		"default user agent": {
			ctxModifiers:      func(ctx context.Context) context.Context { return ctx },
			serverStatusCode:  http.StatusOK,
			expectedUserAgent: "gluetun",
			expectedSecFetch:  "",
			expectedContents:  map[string][]byte{"server.ovpn": []byte(ovpnContent)},
		},
		"custom user agent": {
			ctxModifiers: func(ctx context.Context) context.Context {
				return WithUserAgent(ctx, "Mozilla/5.0")
			},
			serverStatusCode:  http.StatusOK,
			expectedUserAgent: "Mozilla/5.0",
			expectedSecFetch:  "",
			expectedContents:  map[string][]byte{"server.ovpn": []byte(ovpnContent)},
		},
		"browser navigation": {
			ctxModifiers:      WithBrowserNavigation,
			serverStatusCode:  http.StatusOK,
			expectedUserAgent: "gluetun",
			expectedSecFetch:  "navigate",
			expectedContents:  map[string][]byte{"server.ovpn": []byte(ovpnContent)},
		},
		"browser navigation with custom user agent": {
			ctxModifiers: func(ctx context.Context) context.Context {
				ctx = WithUserAgent(ctx, "Mozilla/5.0")
				return WithBrowserNavigation(ctx)
			},
			serverStatusCode:  http.StatusOK,
			expectedUserAgent: "Mozilla/5.0",
			expectedSecFetch:  "navigate",
			expectedContents:  map[string][]byte{"server.ovpn": []byte(ovpnContent)},
		},
		"status code not ok": {
			ctxModifiers:       WithBrowserNavigation,
			serverStatusCode:   http.StatusForbidden,
			expectedUserAgent:  "gluetun",
			expectedSecFetch:   "navigate",
			expectedErrMessage: "HTTP status code not OK",
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			headers := make(chan http.Header, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				headers <- r.Header.Clone()
				w.WriteHeader(testCase.serverStatusCode)
				if testCase.serverStatusCode == http.StatusOK {
					_, _ = w.Write(zipBytes)
				}
			}))
			defer server.Close()

			unzipper := New(server.Client())
			ctx := testCase.ctxModifiers(t.Context())

			contents, err := unzipper.FetchAndExtract(ctx, server.URL)

			var gotHeaders http.Header
			select {
			case gotHeaders = <-headers:
			default:
				t.Fatal("server handler did not receive the request")
			}

			if testCase.expectedErrMessage != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, testCase.expectedErrMessage)
				assert.Nil(t, contents)
			} else {
				require.NoError(t, err)
				assert.Equal(t, testCase.expectedContents, contents)
			}

			assert.Equal(t, testCase.expectedUserAgent, gotHeaders.Get("User-Agent"))
			assert.Equal(t, testCase.expectedSecFetch, gotHeaders.Get("Sec-Fetch-Mode"))
		})
	}
}

func testZip(t *testing.T, files map[string]string) (zipBytes []byte) {
	t.Helper()

	buffer := new(bytes.Buffer)
	writer := zip.NewWriter(buffer)
	for fileName, content := range files {
		file, err := writer.Create(fileName)
		require.NoError(t, err)
		_, err = file.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())

	return buffer.Bytes()
}
