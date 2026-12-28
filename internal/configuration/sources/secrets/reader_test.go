package secrets

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Source_Get(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeSource func(t *testing.T) (source *Source)
		key        string
		value      string
		isSet      bool
	}{
		"empty_key": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
		},
		"no_secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key: "test_file",
		},
		"empty_secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				secretFilepath := filepath.Join(tempDir, "test_file")
				const permission = fs.FileMode(0o600)
				err := os.WriteFile(secretFilepath, nil, permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "test_file",
			isSet: true,
		},
		"default_secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				secretFilepath := filepath.Join(tempDir, "test_file")
				const permission = fs.FileMode(0o600)
				err := os.WriteFile(secretFilepath, []byte{'A'}, permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "test_file",
			value: "A",
			isSet: true,
		},
		"env_specified_secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				secretFilepath := filepath.Join(tempDir, "test_file_custom")
				const permission = fs.FileMode(0o600)
				err := os.WriteFile(secretFilepath, []byte{'A'}, permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ: map[string]string{
						"TEST_FILE_SECRETFILE": secretFilepath,
					},
					warner: NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "test_file",
			value: "A",
			isSet: true,
		},
		"wireguard_persistent_keepalive_interval": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				err := os.WriteFile(filepath.Join(tempDir, "wg0.conf"),
					[]byte("[Peer]\nPersistentKeepalive = 25\n"), 0o600)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "wireguard_persistent_keepalive_interval"),
					[]byte("30s"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "wireguard_persistent_keepalive_interval",
			value: "25",
			isSet: true,
		},
		"wireguard_persistent_keepalive_interval_missing_config_field": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				err := os.WriteFile(filepath.Join(tempDir, "wg0.conf"),
					[]byte("[Peer]\nAllowedIPs = 0.0.0.0/0\n"), 0o600)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "wireguard_persistent_keepalive_interval"),
					[]byte("30s"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "wireguard_persistent_keepalive_interval",
			value: "30s",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_unset": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key: "amneziawg_persistent_keepalive_interval",
		},
		"amneziawg_persistent_keepalive_interval_secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				secretFilepath := filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval")
				const permission = fs.FileMode(0o600)
				err := os.WriteFile(secretFilepath, []byte("25s"), permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_persistent_keepalive_interval",
			value: "25s",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_custom_secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				secretFilepath := filepath.Join(tempDir, "custom_keepalive")
				const permission = fs.FileMode(0o600)
				err := os.WriteFile(secretFilepath, []byte("25s"), permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ: map[string]string{
						"AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL_SECRETFILE": secretFilepath,
					},
					warner: NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_persistent_keepalive_interval",
			value: "25s",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_missing_config_field": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				const permission = fs.FileMode(0o600)
				err := os.Mkdir(filepath.Join(tempDir, "amneziawg"), fs.FileMode(0o700))
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg", "awg0.conf"),
					[]byte("[Interface]\nJc = 4\n"), permission)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_persistent_keepalive_interval",
			value: "25s",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_config_takes_precedence": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				const permission = fs.FileMode(0o600)
				err := os.Mkdir(filepath.Join(tempDir, "amneziawg"), fs.FileMode(0o700))
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg", "awg0.conf"),
					[]byte("[Interface]\n[Peer]\nPersistentKeepalive = 25-35\n"), permission)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_persistent_keepalive_interval",
			value: "25-35",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_zero_config_value_takes_precedence": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				const permission = fs.FileMode(0o600)
				err := os.Mkdir(filepath.Join(tempDir, "amneziawg"), fs.FileMode(0o700))
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg", "awg0.conf"),
					[]byte("[Interface]\n[Peer]\nPersistentKeepalive = 0\n"), permission)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), permission)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_persistent_keepalive_interval",
			value: "0",
			isSet: true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := testCase.makeSource(t)

			value, isSet := source.Get(testCase.key)
			assert.Equal(t, testCase.value, value)
			assert.Equal(t, testCase.isSet, isSet)
		})
	}
}
