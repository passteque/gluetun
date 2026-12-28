package files

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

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
		"secret_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
		"wireguard_persistent_keepalive_interval": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

				wireguardDirectory := filepath.Join(tempDir, "wireguard")
				err := os.Mkdir(wireguardDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(wireguardDirectory, "wg0.conf"),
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

				wireguardDirectory := filepath.Join(tempDir, "wireguard")
				err := os.Mkdir(wireguardDirectory, 0o700)
				require.NoError(t, err)
				err = os.WriteFile(filepath.Join(wireguardDirectory, "wg0.conf"),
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
		"amneziawg_allowed_ips": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()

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

			source := testCase.makeSource(t)

			value, isSet := source.Get(testCase.key)

			assert.Equal(t, testCase.value, value)
			assert.Equal(t, testCase.isSet, isSet)
		})
	}
}

func Test_Source_Read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		makeSource func(t *testing.T) (source *Source)
		environ    []string
		expected   settings.Settings
	}{
		"wireguard_conf_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()
				wireguardDirectory := filepath.Join(tempDir, "wireguard")
				err := os.Mkdir(wireguardDirectory, 0o700)
				require.NoError(t, err)
				const config = `[Interface]
PrivateKey = qOZ8vN2mK4pL7wR1tY6uI3oP5aS9dF0gH8jK2lM4nB0=
Address = 10.0.0.2/32

[Peer]
PublicKey = yGh7mT0FQpV3sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=
Endpoint = 198.51.100.2:51820
PersistentKeepalive = 25
`
				err = os.WriteFile(filepath.Join(wireguardDirectory, "wg0.conf"), []byte(config), 0o600)
				require.NoError(t, err)
				return &Source{
					rootDirectory: tempDir,
					environ:       map[string]string{},
					warner:        NewMockWarner(gomock.NewController(t)),
				}
			},
			environ: []string{
				"VPN_TYPE=wireguard",
				"VPN_SERVICE_PROVIDER=custom",
				"WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL=0",
			},
			expected: settings.Settings{
				VPN: settings.VPN{
					Type: "wireguard",
					Provider: settings.Provider{
						Name: "custom",
						ServerSelection: settings.ServerSelection{
							VPN: "wireguard",
							Wireguard: settings.WireguardSelection{
								PublicKey:    "yGh7mT0FQpV3sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=",
								EndpointIP:   netip.MustParseAddr("198.51.100.2"),
								EndpointPort: new(uint16(51820)),
							},
						},
					},
					Wireguard: settings.Wireguard{
						PrivateKey:                  new("qOZ8vN2mK4pL7wR1tY6uI3oP5aS9dF0gH8jK2lM4nB0="),
						Addresses:                   []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
						PersistentKeepaliveInterval: new(25 * time.Second),
					},
				},
			},
		},
		"amneziawg_conf_file": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()
				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				const config = `[Interface]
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
			expected: settings.Settings{
				VPN: settings.VPN{
					Type: "amneziawg",
					Provider: settings.Provider{
						Name: "custom",
						ServerSelection: settings.ServerSelection{
							VPN: "amneziawg",
							Wireguard: settings.WireguardSelection{
								PublicKey:    "yGh7mT0FQpV3sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M=",
								EndpointIP:   netip.MustParseAddr("198.51.100.2"),
								EndpointPort: new(uint16(51820)),
							},
						},
					},
					AmneziaWg: settings.AmneziaWg{
						Wireguard: settings.Wireguard{
							PrivateKey:   new("qOZ8vN2mK4pL7wR1tY6uI3oP5aS9dF0gH8jK2lM4nB0="),
							PreSharedKey: new("YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g="),
							Addresses:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
							AllowedIPs: []netip.Prefix{
								netip.MustParsePrefix("0.0.0.0/0"),
								netip.MustParsePrefix("::/0"),
							},
						},
						JunkPacketCount:             new(uint16(4)),
						JunkPacketMin:               new(uint16(20)),
						JunkPacketMax:               new(uint16(60)),
						PaddingS1:                   new(uint16(64)),
						PaddingS2:                   new(uint16(65)),
						PaddingS3:                   new(uint16(66)),
						PaddingS4:                   new(uint16(67)),
						HeaderH1:                    new("101-109"),
						HeaderH2:                    new("201-209"),
						HeaderH3:                    new("301-309"),
						HeaderH4:                    new("401-409"),
						InitPacketI1:                new("<b 0x1234>"),
						InitPacketI2:                new("<r 8>"),
						InitPacketI3:                new("<rd 8>"),
						InitPacketI4:                new("<rc 8>"),
						InitPacketI5:                new("<t>"),
						HeaderProtectionKey:         new("B3FQ5cFvE6sJm5xqs0C0PzWm5sQ8mGvQe4U5cUv0M="),
						ContentPaddingAddition:      new([2]uint32{64, 128}),
						RekeyAfterTime:              new([2]uint32{110, 126}),
						RekeyTimeout:                new([2]uint32{5, 5}),
						RejectAfterTime:             new([2]uint32{170, 182}),
						KeepaliveTimeout:            new([2]uint32{12, 17}),
						MaxHandshakeAttempts:        new([2]uint32{3, 3}),
						PersistentKeepaliveInterval: new([2]uint32{25, 35}),
						RandomTrailers:              new(true),
						DisableCookies:              new(true),
					},
				},
			},
		},
		"amneziawg_conf_file_flags_off": {
			makeSource: func(t *testing.T) (source *Source) {
				t.Helper()

				tempDir := t.TempDir()
				amneziawgDirectory := filepath.Join(tempDir, "amneziawg")
				err := os.Mkdir(amneziawgDirectory, 0o700)
				require.NoError(t, err)
				const config = `[Interface]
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
			expected: settings.Settings{
				VPN: settings.VPN{
					Type: "amneziawg",
					Provider: settings.Provider{
						Name: "custom",
						ServerSelection: settings.ServerSelection{
							VPN: "amneziawg",
						},
					},
					AmneziaWg: settings.AmneziaWg{
						RandomTrailers: new(false),
						DisableCookies: new(false),
					},
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := testCase.makeSource(t)
			settingsReader := reader.New(reader.Settings{Sources: []reader.Source{
				source,
				env.New(env.Settings{Environ: testCase.environ}),
			}})
			warner := settings.Warner(nil)
			configuration := settings.Settings{}

			err := configuration.Read(settingsReader, warner)
			require.NoError(t, err)

			assert.Equal(t, testCase.expected, configuration)
		})
	}
}
