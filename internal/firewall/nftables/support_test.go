//go:build linux

package nftables

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_RunUserPostRules(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		fileContent *string
		expectWarn  bool
	}{
		"file_does_not_exist": {},
		"empty_file":          {fileContent: new("")},
		"blank_lines_only":    {fileContent: new("\n  \n\t\n")},
		"comments_only":       {fileContent: new("# comment\n\n# another\n")},
		"iptables_command_is_ignored": {
			fileContent: new("iptables -A INPUT -p tcp --dport 22 -j ACCEPT\n"),
			expectWarn:  true,
		},
		"nft_command_is_ignored":      {fileContent: new("nft add rule inet filter input accept\n"), expectWarn: true},
		"comment_followed_by_command": {fileContent: new("# run me\nnft flush ruleset\n"), expectWarn: true},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockLogger := NewMockLogger(ctrl)
			f := &Firewall{logger: mockLogger}

			rulesFilepath := filepath.Join(t.TempDir(), "user.rules")
			if testCase.fileContent != nil {
				err := os.WriteFile(rulesFilepath, []byte(*testCase.fileContent), 0o600)
				require.NoError(t, err)
			}

			if testCase.expectWarn {
				expectIgnoredWarning(t, mockLogger, rulesFilepath)
			}

			err := f.RunUserPostRules(t.Context(), rulesFilepath)
			assert.NoError(t, err)
		})
	}
}

// expectIgnoredWarning expects a single warning telling the user their rules
// file is ignored, and asserts that the message mentions the file path and
// points toward a vpn up command script.
func expectIgnoredWarning(t *testing.T, mockLogger *MockLogger, rulesFilepath string) {
	t.Helper()

	mockLogger.EXPECT().Warnf(gomock.Any(), rulesFilepath).DoAndReturn(
		func(format string, _ ...any) {
			assert.Contains(t, format, "ignoring user rules file")
			assert.Contains(t, format, "VPN_COMMAND_UP")
		},
	)
}
