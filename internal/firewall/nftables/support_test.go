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
		fileContent   *string
		expectedError string
	}{
		"file_does_not_exist": {},
		"empty_file": {
			fileContent:   new(""),
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"blank_lines_only": {
			fileContent:   new("\n  \n\t\n"),
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"comments_only": {
			fileContent:   new("# comment\n\n# another\n"),
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"iptables_command": {
			fileContent:   new("iptables -A INPUT -p tcp --dport 22 -j ACCEPT\n"),
			expectedError: "the nftables firewall backend does not run commands from it",
		},
		"nft_command": {
			fileContent:   new("nft add rule inet filter input accept\n"),
			expectedError: "the nftables firewall backend does not run commands from it",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := new(Firewall)

			rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
			if testCase.fileContent != nil {
				err := os.WriteFile(rulesFilepath, []byte(*testCase.fileContent), 0o600)
				require.NoError(t, err)
			}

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
