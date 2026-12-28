package alpine

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/qdm12/gluetun/internal/testuser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Alpine_CreateUser(t *testing.T) {
	t.Parallel()

	testuser.RunCasesAsNonRoot(t)

	const initialPasswd = "root:x:0:0:root:/root:/bin/sh\n" //nolint:gosec

	testCases := map[string]struct {
		nonRootOnly     bool
		initialPasswd   string
		passwdMode      fs.FileMode
		createdUsername string
		errWrapped      error
		errContains     string
		expectedPasswd  string
	}{
		"existing_user_with_same_username": {
			initialPasswd:   initialPasswd + "nonrootuser:x:1000:1001::/dev/null:/sbin/nologin\n",
			createdUsername: "nonrootuser",
			expectedPasswd:  initialPasswd + "nonrootuser:x:1000:1001::/dev/null:/sbin/nologin\n",
		},
		"existing_user_with_different_username": {
			initialPasswd:   initialPasswd + "gluetun:x:1000:1001::/dev/null:/sbin/nologin\n",
			createdUsername: "gluetun",
			expectedPasswd:  initialPasswd + "gluetun:x:1000:1001::/dev/null:/sbin/nologin\n",
		},
		"username_taken_by_different_uid": {
			initialPasswd:  initialPasswd + "nonrootuser:x:1001:1001::/dev/null:/sbin/nologin\n",
			errContains:    "user already exists: with name nonrootuser for ID 1001 instead of 1000",
			expectedPasswd: initialPasswd + "nonrootuser:x:1001:1001::/dev/null:/sbin/nologin\n",
		},
		"new_user": {
			initialPasswd:   initialPasswd,
			createdUsername: "nonrootuser",
			expectedPasswd:  initialPasswd + "nonrootuser:x:1000:1001::/dev/null:/sbin/nologin\n",
		},
		"new_user_with_read_only_passwd": {
			nonRootOnly:    true,
			initialPasswd:  initialPasswd,
			passwdMode:     fs.FileMode(0o444),
			errWrapped:     fs.ErrPermission,
			errContains:    "permission denied",
			expectedPasswd: initialPasswd,
		},
		"existing_user_with_read_only_passwd": {
			initialPasswd:   initialPasswd + "nonrootuser:x:1000:1001::/dev/null:/sbin/nologin\n",
			passwdMode:      fs.FileMode(0o444),
			createdUsername: "nonrootuser",
			expectedPasswd:  initialPasswd + "nonrootuser:x:1000:1001::/dev/null:/sbin/nologin\n",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if testCase.nonRootOnly && os.Geteuid() == 0 {
				t.Skip("running as root bypasses file permission checks")
			}

			passwdPath := filepath.Join(t.TempDir(), "passwd")
			err := os.WriteFile(passwdPath, []byte(testCase.initialPasswd), 0o600)
			require.NoError(t, err)
			if testCase.passwdMode != 0 {
				err = os.Chmod(passwdPath, testCase.passwdMode)
				require.NoError(t, err)
			}

			alpine := &Alpine{
				passwdPath: passwdPath,
			}

			createdUsername, err := alpine.CreateUser("nonrootuser", 1000, 1001)

			if testCase.errWrapped != nil {
				assert.ErrorIs(t, err, testCase.errWrapped)
			}
			if testCase.errContains != "" {
				assert.ErrorContains(t, err, testCase.errContains)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.createdUsername, createdUsername)

			passwd, err := os.ReadFile(passwdPath)
			require.NoError(t, err)
			assert.Equal(t, testCase.expectedPasswd, string(passwd))
		})
	}
}
