package settings

import (
	"net/netip"
	"testing"
	"time"

	constvpn "github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Settings_String(t *testing.T) {
	t.Parallel()

	withDefaults := func(s Settings) Settings {
		s.SetDefaults()
		return s
	}

	testCases := map[string]struct {
		settings Settings
		s        string
	}{
		"default settings": {
			settings: withDefaults(Settings{}),
			s: `Settings summary:
├── VPN settings:
|   ├── VPN provider settings:
|   |   ├── Name: private internet access
|   |   └── Server selection settings:
|   |       ├── VPN type: openvpn
|   |       ├── Selection mode: random
|   |       └── OpenVPN server selection settings:
|   |           └── Protocol: UDP
|   ├── OpenVPN settings:
|   |   ├── OpenVPN version: 2.7
|   |   ├── User: [not set]
|   |   ├── Password: [not set]
|   |   ├── Network interface: tun0
|   |   ├── Run OpenVPN as: root
|   |   └── Verbosity level: 1
|   └── Path MTU discovery:
|       ├── ICMP addresses:
|       |   ├── 1.1.1.1
|       |   └── 8.8.8.8
|       └── TCP addresses:
|           ├── 1.1.1.1:53
|           ├── 8.8.8.8:53
|           ├── 1.1.1.1:443
|           ├── 8.8.8.8:443
|           ├── [2606:4700:4700::1111]:53
|           ├── [2001:4860:4860::8888]:53
|           ├── [2606:4700:4700::1111]:443
|           └── [2001:4860:4860::8888]:443
├── DNS settings:
|   ├── Resolvers check: no
|   ├── Upstream resolver type: dot
|   ├── Upstream resolvers:
|   |   └── Cloudflare
|   ├── Caching: yes
|   ├── IPv6: no
|   ├── Update period: every 24h0m0s
|   └── DNS filtering settings:
|       ├── Block malicious: yes
|       └── Block ads: no
├── Firewall settings:
|   ├── Enabled: yes
|   └── Iptables settings:
|       └── Log level: INFO
├── Log settings:
|   └── Log level: INFO
├── IPv6 settings:
|   └── Check addresses:
|       ├── [2001:4860:4860::8888]:53
|       ├── [2606:4700:4700::1111]:53
|       ├── [2001:4860:4860::8888]:443
|       └── [2606:4700:4700::1111]:443
├── Metrics settings:
|   └── Type: noop
├── Health settings:
|   ├── Server listening address: 127.0.0.1:9999
|   ├── Target addresses:
|   |   ├── cloudflare.com:443
|   |   └── github.com:443
|   ├── Small health check type: ICMP echo request
|   |   └── ICMP target IPs:
|   |       ├── 1.1.1.1
|   |       └── 8.8.8.8
|   └── Restart VPN on healthcheck failure: yes
├── SOCKS5 proxy server settings:
|   └── Enabled: no
├── Shadowsocks server settings:
|   └── Enabled: no
├── HTTP proxy settings:
|   └── Enabled: no
├── Control server settings:
|   ├── Listening address: :8000
|   ├── Logging: yes
|   └── Authentication file path: /gluetun/auth/config.toml
├── Storage settings:
|   └── Servers directory path: /gluetun/servers/
├── OS Alpine settings:
|   ├── Process UID: 1000
|   └── Process GID: 1000
├── Public IP settings:
|   ├── IP file path: /tmp/gluetun/ip
|   ├── Public IP data base API: ipinfo
|   └── Public IP data backup APIs:
|       ├── cloudflare
|       ├── ifconfigco
|       └── ip2location
└── Version settings:
    └── Enabled: yes`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := testCase.settings.String()

			assert.Equal(t, testCase.s, s)
		})
	}
}

func Test_Settings_Read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		environ  []string
		expected Settings
	}{
		"amneziawg_configuration_fields": {
			environ: []string{
				"VPN_TYPE=" + constvpn.AmneziaWg,
				"AMNEZIAWG_ALLOWED_IPS=0.0.0.0/0,::/0",
				"AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL=25-35",
				"AMNEZIAWG_RANDOM_TRAILERS=on",
				"AMNEZIAWG_DISABLE_COOKIES=on",
			},
			expected: Settings{
				VPN: VPN{
					Type: constvpn.AmneziaWg,
					Provider: Provider{
						ServerSelection: ServerSelection{
							VPN: constvpn.AmneziaWg,
						},
					},
					AmneziaWg: AmneziaWg{
						Wireguard: Wireguard{
							AllowedIPs: []netip.Prefix{
								netip.MustParsePrefix("0.0.0.0/0"),
								netip.MustParsePrefix("::/0"),
							},
						},
						PersistentKeepaliveInterval: new([2]uint32{25, 35}),
						RandomTrailers:              new(true),
						DisableCookies:              new(true),
					},
				},
			},
		},
		"amneziawg_zero_persistent_keepalive": {
			environ: []string{
				"VPN_TYPE=" + constvpn.AmneziaWg,
				"AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL=0",
			},
			expected: Settings{
				VPN: VPN{
					Type: constvpn.AmneziaWg,
					Provider: Provider{
						ServerSelection: ServerSelection{
							VPN: constvpn.AmneziaWg,
						},
					},
					AmneziaWg: AmneziaWg{
						PersistentKeepaliveInterval: new([2]uint32{0, 0}),
					},
				},
			},
		},
		"amneziawg_duration_persistent_keepalive": {
			environ: []string{
				"VPN_TYPE=" + constvpn.AmneziaWg,
				"AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL=25s",
			},
			expected: Settings{
				VPN: VPN{
					Type: constvpn.AmneziaWg,
					Provider: Provider{
						ServerSelection: ServerSelection{
							VPN: constvpn.AmneziaWg,
						},
					},
					AmneziaWg: AmneziaWg{
						PersistentKeepaliveInterval: new([2]uint32{25, 25}),
					},
				},
			},
		},
		"wireguard_duration_persistent_keepalive": {
			environ: []string{
				"VPN_TYPE=" + constvpn.Wireguard,
				"WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL=25s",
			},
			expected: Settings{
				VPN: VPN{
					Type: constvpn.Wireguard,
					Provider: Provider{
						ServerSelection: ServerSelection{
							VPN: constvpn.Wireguard,
						},
					},
					Wireguard: Wireguard{
						PersistentKeepaliveInterval: new(25 * time.Second),
					},
				},
			},
		},
		"dns_local_nameservers": {
			environ: []string{
				"DNS_LOCAL_NAMESERVERS=192.168.1.1:53,[fd00::53]:53",
			},
			expected: Settings{
				DNS: DNS{
					LocalNameservers: []netip.AddrPort{
						netip.MustParseAddrPort("192.168.1.1:53"),
						netip.MustParseAddrPort("[fd00::53]:53"),
					},
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{env.New(env.Settings{Environ: testCase.environ})},
			})
			ctrl := gomock.NewController(t)
			warner := NewMockWarner(ctrl)
			settings := Settings{}

			err := settings.Read(settingsReader, warner)
			require.NoError(t, err)

			assert.Equal(t, testCase.expected, settings)
		})
	}
}
