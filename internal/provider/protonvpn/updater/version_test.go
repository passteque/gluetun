package updater

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_fetchLinuxClientVersion(t *testing.T) {
	t.Parallel()
	testCases := map[string]struct {
		indexStatus  int
		indexBody    string
		expected     string
		expectedErrs []string
	}{
		"single_published_version": {
			indexStatus: http.StatusOK,
			indexBody: "Package: python3-proton-vpn-local-agent\n" +
				"Version: 1.6.3\n\n" +
				"Package: python3-proton-vpn-api-core\n" +
				"Version: 6.2.0\n\n",
			expected: "6.2.0",
		},
		"highest_of_multiple_versions": {
			indexStatus: http.StatusOK,
			indexBody: "Package: python3-proton-vpn-api-core\n" +
				"Version: 5.8.7\n\n" +
				"Package: python3-proton-vpn-api-core\n" +
				"Version: 6.2.0\n\n" +
				"Package: python3-proton-vpn-api-core\n" +
				"Version: 6.1.2\n\n",
			expected: "6.2.0",
		},
		"debug_symbols_package_ignored": {
			indexStatus: http.StatusOK,
			indexBody: "Package: python3-proton-vpn-api-core-dbgsym\n" +
				"Version: 9.9.9\n\n" +
				"Package: python3-proton-vpn-api-core\n" +
				"Version: 6.2.0\n\n",
			expected: "6.2.0",
		},
		"package_absent": {
			indexStatus: http.StatusOK,
			indexBody: "Package: proton-vpn-gtk-app\n" +
				"Version: 4.20.0\n\n",
			expectedErrs: []string{
				"no version found for package python3-proton-vpn-api-core in apt package index",
			},
		},
		"index_status_not_ok": {
			indexStatus:  http.StatusNotFound,
			indexBody:    "not found",
			expectedErrs: []string{"HTTP status code not OK: Not Found"},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(testCase.indexStatus)
					_, _ = w.Write([]byte(testCase.indexBody))
				},
			))
			defer server.Close()

			version, err := fetchLinuxClientVersion(t.Context(), server.Client(), server.URL)

			if len(testCase.expectedErrs) > 0 {
				require.Error(t, err)
				for _, expectedErr := range testCase.expectedErrs {
					assert.ErrorContains(t, err, expectedErr)
				}
				assert.Empty(t, version)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, testCase.expected, version)
		})
	}
}

func Test_parseLatestClientVersion(t *testing.T) {
	t.Parallel()
	testCases := map[string]struct {
		index    string
		expected string
	}{
		"empty_index": {},
		"epoch_prefix": {
			index:    "Package: python3-proton-vpn-api-core\nVersion: 1:6.3.1\n\n",
			expected: "6.3.1",
		},
		"revision_suffix": {
			index:    "Package: python3-proton-vpn-api-core\nVersion: 6.3.1-2\n\n",
			expected: "6.3.1",
		},
		"four_part_version": {
			index:    "Package: python3-proton-vpn-api-core\nVersion: 6.4.0.3\n\n",
			expected: "6.4.0",
		},
		"higher_patch_wins": {
			index: "Package: python3-proton-vpn-api-core\nVersion: 6.4.0.3\n\n" +
				"Package: python3-proton-vpn-api-core\nVersion: 6.4.1\n\n",
			expected: "6.4.1",
		},
		"malformed_versions_ignored": {
			index: "Package: python3-proton-vpn-api-core\nVersion: not-a-version\n\n" +
				"Package: python3-proton-vpn-api-core\nVersion: 6.2.0\n\n",
			expected: "6.2.0",
		},
		"only_malformed_versions": {
			index: "Package: python3-proton-vpn-api-core\nVersion: not-a-version\n\n",
		},
		"version_without_package": {
			index: "Version: 6.2.0\n\n",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			version, err := parseLatestClientVersion(strings.NewReader(testCase.index))

			require.NoError(t, err)
			assert.Equal(t, testCase.expected, version)
		})
	}
}
