package files

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
)

func ptrTo[T any](value T) *T { return &value }

func Test_Source_ParseWireguardConf(t *testing.T) {
	t.Parallel()

	t.Run("fail reading from file", func(t *testing.T) {
		t.Parallel()

		dirPath := t.TempDir()
		wireguard, err := ParseWireguardConf(dirPath)
		assert.Equal(t, WireguardConfig{}, wireguard)
		assert.Error(t, err)
		assert.Regexp(t, `loading ini from reader: BOM: read .+: is a directory`, err.Error())
	})

	t.Run("no file", func(t *testing.T) {
		t.Parallel()

		noFile := filepath.Join(t.TempDir(), "doesnotexist")
		wireguard, err := ParseWireguardConf(noFile)
		assert.Equal(t, WireguardConfig{}, wireguard)
		assert.NoError(t, err)
	})

	testCases := map[string]struct {
		fileContent string
		wireguard   WireguardConfig
		errMessage  string
	}{
		"ini load error": {
			fileContent: "invalid",
			errMessage:  "loading ini from reader: key-value delimiter not found: invalid",
		},
		"empty file": {},
		"interface_section_missing": {
			fileContent: `
[Peer]
PresharedKey = YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g=
`,
			wireguard: WireguardConfig{
				PreSharedKey: ptrTo("YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g="),
			},
		},
		"success": {
			fileContent: `
[Interface]
PrivateKey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=
Address = 10.38.22.35/32
DNS = 193.138.218.74

[Peer]
PresharedKey = YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g=
AllowedIPs = 0.0.0.0/0,::/0
PersistentKeepalive = 25
`,
			wireguard: WireguardConfig{
				PrivateKey:          ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8="),
				PreSharedKey:        ptrTo("YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g="),
				Addresses:           ptrTo("10.38.22.35/32"),
				AllowedIPs:          ptrTo("0.0.0.0/0,::/0"),
				PersistentKeepalive: ptrTo("25"),
			},
		},
		"repeated_addresses_and_allowed_ips": {
			fileContent: `
[Interface]
PrivateKey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=
Address = 10.38.22.35/32
Address = fd00::2/128

[Peer]
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
`,
			wireguard: WireguardConfig{
				PrivateKey: ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8="),
				Addresses:  ptrTo("10.38.22.35/32,fd00::2/128"),
				AllowedIPs: ptrTo("0.0.0.0/0,::/0"),
			},
		},
		"last_values_used_with_multiple_peers": {
			fileContent: `
[Peer]
PublicKey = YJ680VN+dGrdsWNjSFqZ6vvwuiNhbq502ZL3G7Q3o3g=
PresharedKey = oMNSf/zJ0pt1ciy+qIRk8Rlyfs9accwuRLnKd85Yl1Q=
AllowedIPs = 0.0.0.0/0
Endpoint = 1.2.3.4:51820
PersistentKeepalive = 25

[Peer]
PublicKey = oMNSf/zJ0pt1ciy+qIRk8Rlyfs9accwuRLnKd85Yl1Q=
AllowedIPs = 192.168.0.0/16
Endpoint = 5.6.7.8:51821
PersistentKeepalive = 0

[Peer]
PublicKey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=
PresharedKey =
AllowedIPs = 10.0.0.0/8
AllowedIPs = 172.16.0.0/12
Endpoint = 1.2.3.4:51820
PersistentKeepalive = 25
`,
			wireguard: WireguardConfig{
				PublicKey:           ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8="),
				PreSharedKey:        ptrTo(""),
				AllowedIPs:          ptrTo("10.0.0.0/8,172.16.0.0/12"),
				EndpointIP:          ptrTo("1.2.3.4"),
				EndpointPort:        ptrTo("51820"),
				PersistentKeepalive: ptrTo("25"),
			},
		},
		"lowercase_keys_and_last_peer_without_allowed_ips": {
			fileContent: `
[interface]
address = 10.38.22.35/32
address = fd00::2/128

[peer]
allowedips = 0.0.0.0/0
allowedips = ::/0

[peer]
publickey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=
`,
			wireguard: WireguardConfig{
				Addresses:  ptrTo("10.38.22.35/32,fd00::2/128"),
				PublicKey:  ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8="),
				AllowedIPs: ptrTo("0.0.0.0/0,::/0"),
			},
		},
		"repeated_allowed_ips_of_previous_peer_ignored": {
			fileContent: `
[Peer]
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0

[Peer]
AllowedIPs = 10.0.0.0/8
`,
			wireguard: WireguardConfig{
				AllowedIPs: ptrTo("10.0.0.0/8"),
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			configFile := filepath.Join(t.TempDir(), "wg.conf")
			const permission = fs.FileMode(0o600)
			err := os.WriteFile(configFile, []byte(testCase.fileContent), permission)
			require.NoError(t, err)

			wireguard, err := ParseWireguardConf(configFile)

			assert.Equal(t, testCase.wireguard, wireguard)
			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_parseWireguardInterfaceSection(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		iniData  string
		expected WireguardConfig
	}{
		"no_fields": {
			iniData: `[Interface]`,
		},
		"only_private_key": {
			iniData: `[Interface]
PrivateKey = x
`,
			expected: WireguardConfig{PrivateKey: ptrTo("x")},
		},
		"all_fields": {
			iniData: `
[Interface]
PrivateKey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=
Address = 10.38.22.35/32
`,
			expected: WireguardConfig{
				PrivateKey: ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8="),
				Addresses:  ptrTo("10.38.22.35/32"),
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			iniFile, err := ini.Load([]byte(testCase.iniData))
			require.NoError(t, err)
			iniSection, err := iniFile.GetSection("Interface")
			require.NoError(t, err)

			config := WireguardConfig{}
			parseWireguardInterfaceSection(iniSection, &config)

			assert.Equal(t, testCase.expected, config)
		})
	}
}

func Test_parseWireguardPeerSection(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		iniData  string
		expected WireguardConfig
	}{
		"public key set": {
			iniData: `[Peer]
PublicKey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=`,
			expected: WireguardConfig{PublicKey: ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=")},
		},
		"endpoint_only_host": {
			iniData: `[Peer]
Endpoint = x`,
			expected: WireguardConfig{EndpointIP: ptrTo("x")},
		},
		"endpoint_no_port": {
			iniData: `[Peer]
Endpoint = x:`,
			expected: WireguardConfig{
				EndpointIP:   ptrTo("x"),
				EndpointPort: ptrTo(""),
			},
		},
		"valid_endpoint": {
			iniData: `[Peer]
Endpoint = 1.2.3.4:51820`,
			expected: WireguardConfig{
				EndpointIP:   ptrTo("1.2.3.4"),
				EndpointPort: ptrTo("51820"),
			},
		},
		"all_set": {
			iniData: `[Peer]
PublicKey = QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8=
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0,::/0
PersistentKeepalive = 25-35`,
			expected: WireguardConfig{
				PublicKey:           ptrTo("QOlCgyA/Sn/c/+YNTIEohrjm8IZV+OZ2AUFIoX20sk8="),
				EndpointIP:          ptrTo("1.2.3.4"),
				EndpointPort:        ptrTo("51820"),
				AllowedIPs:          ptrTo("0.0.0.0/0,::/0"),
				PersistentKeepalive: ptrTo("25-35"),
			},
		},
		"ipv6_endpoint": {
			iniData: `[Peer]
Endpoint = [2a02:bbbb:aaaa:8075::10]:51820`,
			expected: WireguardConfig{
				EndpointIP:   ptrTo("2a02:bbbb:aaaa:8075::10"),
				EndpointPort: ptrTo("51820"),
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			iniFile, err := ini.Load([]byte(testCase.iniData))
			require.NoError(t, err)
			iniSection, err := iniFile.GetSection("Peer")
			require.NoError(t, err)

			config := WireguardConfig{}
			parseWireguardPeerSection(iniSection, &config)

			assert.Equal(t, testCase.expected, config)
		})
	}
}
