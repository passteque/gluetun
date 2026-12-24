//go:build linux

package nftables

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Firewall_RunUserPostRules(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		setupRulesFile func(t *testing.T) (rulesFilepath string)
		expectedError  string
	}{
		"file_does_not_exist": {
			setupRulesFile: func(t *testing.T) string {
				t.Helper()
				return filepath.Join(t.TempDir(), "user.rules")
			},
		},
		"empty_file": {
			setupRulesFile: func(t *testing.T) string {
				t.Helper()
				rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
				err := os.WriteFile(rulesFilepath, []byte(""), 0o600)
				require.NoError(t, err)
				return rulesFilepath
			},
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"blank_lines_only": {
			setupRulesFile: func(t *testing.T) string {
				t.Helper()
				rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
				err := os.WriteFile(rulesFilepath, []byte("\n  \n\t\n"), 0o600)
				require.NoError(t, err)
				return rulesFilepath
			},
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"comments_only": {
			setupRulesFile: func(t *testing.T) string {
				t.Helper()
				rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
				err := os.WriteFile(rulesFilepath, []byte("# comment\n\n# another\n"), 0o600)
				require.NoError(t, err)
				return rulesFilepath
			},
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"iptables_command": {
			setupRulesFile: func(t *testing.T) string {
				t.Helper()
				rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
				err := os.WriteFile(rulesFilepath,
					[]byte("iptables -A INPUT -p tcp --dport 22 -j ACCEPT\n"), 0o600)
				require.NoError(t, err)
				return rulesFilepath
			},
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"nft_command": {
			setupRulesFile: func(t *testing.T) string {
				t.Helper()
				rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
				err := os.WriteFile(rulesFilepath,
					[]byte("nft add rule inet filter input accept\n"), 0o600)
				require.NoError(t, err)
				return rulesFilepath
			},
			expectedError: "the nftables firewall backend does not run commands from it",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := new(Firewall)
			rulesFilepath := testCase.setupRulesFile(t)

			err := f.RunUserPostRules(t.Context(), rulesFilepath)

			if testCase.expectedError == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, testCase.expectedError)
			assert.ErrorContains(t, err, rulesFilepath,
				"the error mentions the file to remove")
			assert.ErrorContains(t, err, "VPN_COMMAND_UP",
				"the error points toward a vpn up command script")
		})
	}
}
