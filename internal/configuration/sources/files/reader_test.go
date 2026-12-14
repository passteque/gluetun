package files

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Source_Get(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeSource func(t *testing.T, tempDir string) (source *Source)
		key        string
		value      string
		isSet      bool
	}{
		"empty_key": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
		},
		"no_secret_file": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key: "test_file",
		},
		"secret_file": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				err := os.WriteFile(filepath.Join(tempDir, "test_file"), []byte("A"), 0o600)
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
		"custom_secret_file": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				customFilepath := filepath.Join(tempDir, "custom_file")
				err := os.WriteFile(customFilepath, []byte("A"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ: map[string]string{
						"TEST_FILE_FILE": customFilepath,
					},
					warner: NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "test_file",
			value: "A",
			isSet: true,
		},
		"amneziawg_allowed_ips": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\n[Peer]\nAllowedIPs = 0.0.0.0/0,::/0\n"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_allowed_ips",
			value: "0.0.0.0/0,::/0",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\n[Peer]\nPersistentKeepalive = 25-35\n"), 0o600)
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
		"amneziawg_random_trailers": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\nRandomTrailers = on\n"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_random_trailers",
			value: "on",
			isSet: true,
		},
		"amneziawg_disable_cookies": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\nDisableCookies = on\n"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_disable_cookies",
			value: "on",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_unset": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			key: "amneziawg_persistent_keepalive_interval",
		},
		"amneziawg_persistent_keepalive_interval_secret_file": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				err := os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), 0o600)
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
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				customFilepath := filepath.Join(tempDir, "custom_keepalive")
				err := os.WriteFile(customFilepath, []byte("25s"), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ: map[string]string{
						"AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL_FILE": customFilepath,
					},
					warner: NewMockWarner(gomock.NewController(t)),
				}
			},
			key:   "amneziawg_persistent_keepalive_interval",
			value: "25s",
			isSet: true,
		},
		"amneziawg_persistent_keepalive_interval_missing_config_field": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\nJc = 4\n"), 0o600)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), 0o600)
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
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\n[Peer]\nPersistentKeepalive = 25-35\n"), 0o600)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), 0o600)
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
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"),
					[]byte("[Interface]\n[Peer]\nPersistentKeepalive = 0\n"), 0o600)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(tempDir, "amneziawg_persistent_keepalive_interval"),
					[]byte("25s"), 0o600)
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

			source := testCase.makeSource(t, t.TempDir())

			value, isSet := source.Get(testCase.key)

			assert.Equal(t, testCase.value, value)
			assert.Equal(t, testCase.isSet, isSet)
		})
	}
}

func Test_Source_Read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeSource func(t *testing.T, tempDir string) (source *Source)
		environ    []string
		check      func(t *testing.T, configuration settings.Settings)
	}{
		"amneziawg_conf_file": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				config := `[Interface]
PrivateKey = qOZ8vN2mK4pL7wR1tY6uI3oP5aS9dF0gH8jK2lM4nB0=
Address = 10.0.0.2/32
Jc = 4
Jmin = 20
Jmax = 60
S1 = 64
S2 = 65
S3 = 66
S4 = 67
H1 = 101-109
H2 = 201-209
H3 = 301-309
H4 = 401-409
I1 = <b 0x1234>
I2 = <r 8>
I3 = <rd 8>
I4 = <rc 8>
I5 = <t>
HeaderProtectionKey = B3FQ5cFvE6sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=
ContentPaddingAddition = 64-128
RekeyAfterTime = 110-126
RekeyTimeout = 5
RejectAfterTime = 170-182
KeepaliveTimeout = 12-17
MaxHandshakeAttempts = 3
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = yGh7mT0FQpV3sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=
PresharedKey = YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g=
Endpoint = 198.51.100.2:51820
AllowedIPs = 0.0.0.0/0,::/0
PersistentKeepalive = 25-35
`
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"), []byte(config), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			environ: []string{
				"VPN_TYPE=amneziawg",
				"VPN_SERVICE_PROVIDER=custom",
				"AMNEZIAWG_RANDOM_TRAILERS=off",
				"AMNEZIAWG_DISABLE_COOKIES=off",
				"AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL=0",
				"AMNEZIAWG_ALLOWED_IPS=10.0.0.0/8",
			},
			check: func(t *testing.T, configuration settings.Settings) {
				t.Helper()

				amneziaWG := configuration.VPN.AmneziaWg
				assert.Equal(t, "qOZ8vN2mK4pL7wR1tY6uI3oP5aS9dF0gH8jK2lM4nB0=",
					*amneziaWG.Wireguard.PrivateKey)
				assert.Equal(t, "YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g=",
					*amneziaWG.Wireguard.PreSharedKey)
				assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
					amneziaWG.Wireguard.Addresses)
				assert.Equal(t, []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
				}, amneziaWG.Wireguard.AllowedIPs)
				assert.Equal(t, uint16(4), *amneziaWG.JunkPacketCount)
				assert.Equal(t, uint16(20), *amneziaWG.JunkPacketMin)
				assert.Equal(t, uint16(60), *amneziaWG.JunkPacketMax)
				assert.Equal(t, [4]uint16{64, 65, 66, 67}, [4]uint16{
					*amneziaWG.PaddingS1, *amneziaWG.PaddingS2, *amneziaWG.PaddingS3, *amneziaWG.PaddingS4,
				})
				assert.Equal(t, [4]string{"101-109", "201-209", "301-309", "401-409"}, [4]string{
					*amneziaWG.HeaderH1, *amneziaWG.HeaderH2, *amneziaWG.HeaderH3, *amneziaWG.HeaderH4,
				})
				assert.Equal(t, [5]string{"<b 0x1234>", "<r 8>", "<rd 8>", "<rc 8>", "<t>"}, [5]string{
					*amneziaWG.InitPacketI1, *amneziaWG.InitPacketI2, *amneziaWG.InitPacketI3,
					*amneziaWG.InitPacketI4, *amneziaWG.InitPacketI5,
				})
				assert.Equal(t, "B3FQ5cFvE6sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=",
					*amneziaWG.HeaderProtectionKey)
				assert.Equal(t, [2]uint32{64, 128}, *amneziaWG.ContentPaddingAddition)
				assert.Equal(t, [2]uint32{110, 126}, *amneziaWG.RekeyAfterTime)
				assert.Equal(t, [2]uint32{5, 5}, *amneziaWG.RekeyTimeout)
				assert.Equal(t, [2]uint32{170, 182}, *amneziaWG.RejectAfterTime)
				assert.Equal(t, [2]uint32{12, 17}, *amneziaWG.KeepaliveTimeout)
				assert.Equal(t, [2]uint32{3, 3}, *amneziaWG.MaxHandshakeAttempts)
				assert.Equal(t, [2]uint32{25, 35}, *amneziaWG.PersistentKeepaliveInterval)
				assert.Zero(t, *amneziaWG.Wireguard.PersistentKeepaliveInterval)
				assert.True(t, *amneziaWG.RandomTrailers)
				assert.True(t, *amneziaWG.DisableCookies)

				selection := configuration.VPN.Provider.ServerSelection.Wireguard
				assert.Equal(t, "yGh7mT0FQpV3sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=", selection.PublicKey)
				assert.Equal(t, netip.MustParseAddr("198.51.100.2"), selection.EndpointIP)
				assert.Equal(t, uint16(51820), *selection.EndpointPort)
			},
		},
		"amneziawg_conf_file_flags_off": {
			makeSource: func(t *testing.T, tempDir string) (source *Source) {
				t.Helper()

				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				config := `[Interface]
RandomTrailers = off
DisableCookies = off
`
				err = os.WriteFile(filepath.Join(amneziawgDirectory, "awg0.conf"), []byte(config), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			environ: []string{
				"VPN_TYPE=amneziawg",
				"VPN_SERVICE_PROVIDER=custom",
			},
			check: func(t *testing.T, configuration settings.Settings) {
				t.Helper()

				amneziaWG := configuration.VPN.AmneziaWg
				assert.False(t, *amneziaWG.RandomTrailers)
				assert.False(t, *amneziaWG.DisableCookies)
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := testCase.makeSource(t, t.TempDir())
			settingsReader := reader.New(reader.Settings{Sources: []reader.Source{
				source,
				env.New(env.Settings{Environ: testCase.environ}),
			}})
			configuration := settings.Settings{}

			err := configuration.Read(settingsReader, nil)
			require.NoError(t, err)
			configuration.SetDefaults()

			testCase.check(t, configuration)
		})
	}
}
